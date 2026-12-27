package app

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"strings"
)

// ReplicaLocation reads from a Litestream configuration where the replica is:
// "s3://bucket/path" or "file:/directory". The endpoint is left out, so that
// two spellings of one store do not pass for two places. It reads only the
// plain block form the shipped file has.
func ReplicaLocation(configPath string) (string, error) {
	f, err := os.Open(configPath)
	if err != nil {
		return "", fmt.Errorf("open the replica configuration: %w", err)
	}
	defer f.Close()
	values := map[string]string{}
	lines := bufio.NewScanner(io.LimitReader(f, 64<<10))
	inside := -1
scan:
	for lines.Scan() {
		line := lines.Text()
		text := strings.TrimLeft(line, " -")
		indent := len(line) - len(text)
		key, value, found := strings.Cut(text, ":")
		if !found || strings.HasPrefix(text, "#") {
			continue
		}
		value, _, _ = strings.Cut(value, " #")
		value = strings.Trim(strings.TrimSpace(value), `"'`)
		switch {
		case inside < 0:
			if key == "replica" || key == "replicas" {
				inside = indent
			}
		case indent <= inside:
			break scan // the block ended; only the first one counts
		case values[key] == "":
			values[key] = value
		}
	}
	if err := lines.Err(); err != nil {
		return "", fmt.Errorf("read the replica configuration: %w", err)
	}
	if raw := values["url"]; raw != "" {
		u, err := url.Parse(raw)
		if err != nil {
			return "", errors.New("the replica URL cannot be read")
		}
		values["type"], values["bucket"], values["path"] = u.Scheme, u.Host, u.Path
	}
	switch p := values["path"]; {
	case values["type"] == "file" && p != "":
		return "file:" + path.Clean(p), nil
	case values["bucket"] != "" && p != "":
		return "s3://" + values["bucket"] + "/" + strings.Trim(path.Clean("/"+p), "/"), nil
	}
	return "", errors.New("the replica configuration names no location")
}

// checkReplicaPath refuses two hubs writing one replica, which corrupts it
// without any error. A standby's configuration names what it reads, the
// primary's path, so only a hub configured as primary is judged.
func (c *Config) checkReplicaPath() error {
	if !c.Standby && c.Replica != nil && c.Peer != nil &&
		c.ReplicaPath != "" && c.ReplicaPath == c.Peer.ReplicaPath {
		return fmt.Errorf("the replica path %s is the one the other hub writes to; give each hub its own", c.ReplicaPath)
	}
	return nil
}
