//go:build lab

package ha_test

import (
	"bufio"
	"bytes"
	"crypto/md5"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeS3 is as much of the S3 API, path style only, as Litestream uses. It
// does not check signatures, only which key ID signed.
type fakeS3 struct {
	keyID, secret string
	url           string

	mu      sync.Mutex
	objects map[string]object
	parts   map[string]map[int][]byte
	mode    string // "", "error", "deny" or "hang"
	release chan struct{}
	seen    map[string]int // requests by method and kind
	leaks   []string       // requests that carried the secret
	clashes int            // uploads that replaced a different object
}

type object struct {
	data []byte
	at   time.Time
	meta http.Header
}

func newFakeS3(t *testing.T, keyID, secret string) *fakeS3 {
	s := &fakeS3{keyID: keyID, secret: secret, objects: map[string]object{}, parts: map[string]map[int][]byte{},
		seen: map[string]int{}, release: make(chan struct{})}
	srv := httptest.NewServer(s)
	s.url = srv.URL
	t.Cleanup(func() { s.set(""); srv.CloseClientConnections(); srv.Close() })
	return s
}

func (s *fakeS3) set(mode string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mode == "hang" {
		close(s.release)
		s.release = make(chan struct{})
	}
	s.mode = mode
}

// keys lists the objects under a prefix with a digest of each.
func (s *fakeS3) keys(prefix string) map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]string{}
	for k, o := range s.objects {
		if strings.HasPrefix(k, prefix) {
			sum := md5.Sum(o.data)
			out[k] = hex.EncodeToString(sum[:])
		}
	}
	return out
}

func s3Error(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	fmt.Fprintf(w, "<Error><Code>%s</Code><Message>%s</Message></Error>", code, code)
}

// readBody undoes the chunked signing encoding of the AWS SDK.
func readBody(r *http.Request) ([]byte, error) {
	if !strings.HasPrefix(r.Header.Get("X-Amz-Content-Sha256"), "STREAMING-") {
		return io.ReadAll(r.Body)
	}
	br := bufio.NewReader(r.Body)
	var out bytes.Buffer
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, err
		}
		size, _, _ := strings.Cut(strings.TrimSpace(line), ";")
		n, err := strconv.ParseInt(size, 16, 64)
		if err != nil {
			return nil, err
		}
		if n == 0 {
			_, _ = io.Copy(io.Discard, br)
			return out.Bytes(), nil
		}
		if _, err := io.CopyN(&out, br, n); err != nil {
			return nil, err
		}
		if _, err := br.ReadString('\n'); err != nil {
			return nil, err
		}
	}
}

func (s *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := readBody(r)
	if err != nil {
		s3Error(w, 400, "IncompleteBody")
		return
	}
	bucket, key, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	q := r.URL.Query()

	s.mu.Lock()
	for name, values := range r.Header {
		if strings.Contains(strings.Join(values, ","), s.secret) {
			s.leaks = append(s.leaks, "header "+name)
		}
	}
	if strings.Contains(r.URL.String(), s.secret) {
		s.leaks = append(s.leaks, "url")
	}
	mode, release := s.mode, s.release
	kind := r.Method
	if key == "" {
		kind += " bucket"
	}
	s.seen[kind]++
	s.mu.Unlock()

	switch {
	case mode == "hang":
		select {
		case <-release:
		case <-r.Context().Done():
		}
		s3Error(w, 503, "SlowDown")
		return
	case mode == "error":
		s3Error(w, 500, "InternalError")
		return
	case mode == "deny" || !strings.Contains(r.Header.Get("Authorization"), "Credential="+s.keyID+"/"):
		s3Error(w, 403, "AccessDenied")
		return
	case bucket != "bucket":
		s3Error(w, 404, "NoSuchBucket")
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	etag := func(b []byte) string { sum := md5.Sum(b); return `"` + hex.EncodeToString(sum[:]) + `"` }
	meta := http.Header{}
	for name, v := range r.Header {
		if strings.HasPrefix(name, "X-Amz-Meta-") {
			meta[name] = v
		}
	}
	switch {
	case r.Method == http.MethodGet && key == "" && q.Get("list-type") == "2":
		s.list(w, q.Get("prefix"), q.Get("delimiter"), max(q.Get("start-after"), q.Get("continuation-token")), q.Get("max-keys"))
	case r.Method == http.MethodPost && q.Has("delete"):
		var req struct {
			Object []struct{ Key string }
		}
		if xml.Unmarshal(body, &req) != nil {
			s3Error(w, 400, "MalformedXML")
			return
		}
		for _, o := range req.Object {
			delete(s.objects, o.Key)
		}
		fmt.Fprint(w, "<DeleteResult></DeleteResult>")
	case r.Method == http.MethodPost && q.Has("uploads"):
		id := strconv.Itoa(len(s.parts) + 1)
		s.parts[id] = map[int][]byte{}
		s.objects["\x00"+id] = object{meta: meta}
		fmt.Fprintf(w, "<InitiateMultipartUploadResult><Bucket>bucket</Bucket><Key>%s</Key><UploadId>%s</UploadId></InitiateMultipartUploadResult>", key, id)
	case r.Method == http.MethodPut && q.Has("uploadId"):
		n, _ := strconv.Atoi(q.Get("partNumber"))
		s.parts[q.Get("uploadId")][n] = body
		w.Header().Set("ETag", etag(body))
	case r.Method == http.MethodPost && q.Has("uploadId"):
		id := q.Get("uploadId")
		var all []byte
		for i := 1; i <= len(s.parts[id]); i++ {
			all = append(all, s.parts[id][i]...)
		}
		s.objects[key] = object{data: all, at: time.Now(), meta: s.objects["\x00"+id].meta}
		delete(s.objects, "\x00"+id)
		fmt.Fprintf(w, "<CompleteMultipartUploadResult><Key>%s</Key><ETag>%s</ETag></CompleteMultipartUploadResult>", key, etag(all))
	case r.Method == http.MethodPut:
		if _, ok := s.objects[key]; ok && r.Header.Get("If-None-Match") == "*" {
			s3Error(w, 412, "PreconditionFailed")
			return
		}
		if old, ok := s.objects[key]; ok && !bytes.Equal(old.data, body) {
			s.clashes++
		}
		s.objects[key] = object{data: body, at: time.Now(), meta: meta}
		w.Header().Set("ETag", etag(body))
	case r.Method == http.MethodGet || r.Method == http.MethodHead:
		o, ok := s.objects[key]
		if !ok {
			s3Error(w, 404, "NoSuchKey")
			return
		}
		for name, v := range o.meta {
			w.Header()[name] = v
		}
		w.Header().Set("ETag", etag(o.data))
		http.ServeContent(w, r, "", o.at, bytes.NewReader(o.data))
	case r.Method == http.MethodDelete:
		delete(s.objects, key)
		w.WriteHeader(204)
	default:
		s3Error(w, 501, "NotImplemented")
	}
}

func (s *fakeS3) list(w http.ResponseWriter, prefix, delimiter, after, maxKeys string) {
	limit, err := strconv.Atoi(maxKeys)
	if err != nil || limit <= 0 || limit > 1000 {
		limit = 1000
	}
	var keys []string
	for k := range s.objects {
		if strings.HasPrefix(k, prefix) && k > after {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	var b strings.Builder
	common := map[string]bool{}
	n, last, truncated := 0, "", false
	for _, k := range keys {
		if delimiter != "" {
			if head, _, found := strings.Cut(k[len(prefix):], delimiter); found {
				if p := prefix + head + delimiter; !common[p] {
					common[p] = true
					fmt.Fprintf(&b, "<CommonPrefixes><Prefix>%s</Prefix></CommonPrefixes>", p)
				}
				continue
			}
		}
		if n == limit {
			truncated = true
			break
		}
		o := s.objects[k]
		fmt.Fprintf(&b, "<Contents><Key>%s</Key><LastModified>%s</LastModified><Size>%d</Size></Contents>",
			k, o.at.UTC().Format("2006-01-02T15:04:05.000Z"), len(o.data))
		n, last = n+1, k
	}
	w.Header().Set("Content-Type", "application/xml")
	fmt.Fprintf(w, "<ListBucketResult><Name>bucket</Name><KeyCount>%d</KeyCount><IsTruncated>%t</IsTruncated>", n, truncated)
	if truncated {
		fmt.Fprintf(w, "<NextContinuationToken>%s</NextContinuationToken>", last)
	}
	fmt.Fprintf(w, "%s</ListBucketResult>", b.String())
}
