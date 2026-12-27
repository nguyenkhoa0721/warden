package collect

import (
	"strings"
	"testing"
	"unicode/utf8"
)

const canary = "Zq9xK2vLm"

func TestRedactHidesSecrets(t *testing.T) {
	s := canary
	cases := [][]string{
		{"app", "--password=" + s},
		{"app", "--password", s},
		{"app", "--password", "two words " + s},
		{"app", "--password=two words " + s},
		{"app", "--token", "-" + s},
		{"app", "--use-token", "--secret", s},
		{"app", "--api-key:" + s},
		{"app", "-passwd", s},
		{"env", "DB_PASSWORD=" + s, "run"},
		{"env", "AWS_SECRET_ACCESS_KEY=" + s},
		{"env", "STRIPE_KEY=" + s},
		{"env", "MYSQL_PWD=" + s},
		{"sh", "-c", "PGPASSWORD=" + s + " psql -h db"},
		{"sh", "-c", "export TOKEN='a " + s + "'; run"},
		{"sh", "-c", "mysql -uroot -p" + s + " db"},
		{"sh", "-c", `sh -c "redis-cli -a ` + s + ` ping"`},
		{"mysql", "-p" + s},
		{"/usr/bin/mysqldump", "-u", "root", "-p" + s, "db"},
		{"sshpass", "-p", s, "ssh", "h"},
		{"redis-cli", "-a", s},
		{"redis-server", "--requirepass", s},
		{"redis-cli", "AUTH", s},
		{"curl", "-u", "admin:" + s, "http://x"},
		{"curl", "-uadmin:" + s, "http://x"},
		{"curl", "--user", "admin:" + s, "http://x"},
		{"curl", "-H", "Authorization: Bearer " + s, "http://x"},
		{"curl", "-H", "Authorization:Basic " + s},
		{"curl", "-H", "X-Api-Key: " + s},
		{"curl", "--cookie", "sid=" + s},
		{"sh", "-c", `curl -H "Authorization: Bearer ` + s + `" http://x`},
		{"curl", "https://user:" + s + "@example.com/x"},
		{"curl", "https://" + s + "@github.com/a/b"},
		{"git", "clone", "https://x:pa/ss@" + s + "@host/repo"},
		{"pg_dump", "postgres://app:" + s + "@10.0.0.1:5432/db"},
		{"app", "--db", "app:" + s + "@tcp(db:3306)/x"},
		{"app", "app:" + s + "@db.local:5432/x"},
		{"wget", "https://h/x?a=1&access_token=" + s},
		{"app", `{"user":"a", "password": "` + s + `"}`},
		{"app", `{"client_secret":"` + s + `"}`},
		{"kubectl", "create", "--from-literal=password=" + s},
		{"docker", "login", "-u", "me", "-p", s},
		{"docker", "run", "-e", "API_TOKEN=" + s, "img"},
		{"openssl", "enc", "-pass", "pass:" + s},
		{"mysql", "-e", "CREATE USER a IDENTIFIED BY '" + s + "'"},
		{"run", "ghp_" + strings.Repeat("A", 8) + s},
		{"run", "sk-ant-" + strings.Repeat("A", 12) + s},
		{"run", "eyJhbGciOi.eyJzdWIiOi." + s},
		{"run", "https://hooks.slack.com/services/T0/B0/" + s},
		{"run", "-----BEGIN OPENSSH PRIVATE KEY-----\n" + s},
		{"postgres: user db " + "password=" + s},
	}
	for _, args := range cases {
		if got := RedactArgs(args); strings.Contains(got, s) {
			t.Errorf("%q leaked: %q", args, got)
		}
	}
}

func TestRedactKeepsOrdinaryCommands(t *testing.T) {
	for _, c := range []string{
		"nginx: master process /usr/sbin/nginx",
		"/usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock",
		"ssh -p 2222 git@github.com",
		"git clone git@github.com:org/repo.git",
		"xmrig -o stratum+tcp://pool.example:3333 --donate-level=1",
		"ls -p /tmp",
	} {
		if got := RedactLine(c); got != c {
			t.Errorf("RedactLine(%q) = %q", c, got)
		}
	}
}

func TestRedactBounds(t *testing.T) {
	got := RedactArgs([]string{"a\x00\n\x1b", strings.Repeat("é", 4000)})
	if len(got) > MaxCommandBytes || !utf8.ValidString(got) || strings.ContainsAny(got, "\x00\n\x1b") {
		t.Fatalf("%d %q", len(got), got)
	}
}

func FuzzRedact(f *testing.F) {
	f.Add("app", "--x", "sh -c 'a=1'", "password")
	f.Add("curl", "-u", "://@:", "TOKEN")
	f.Add("\"", "-----BEGIN PRIVATE KEY", "=:\"'", "secret")
	f.Fuzz(func(t *testing.T, a, b, c, name string) {
		for _, s := range []string{RedactArgs([]string{a, b, c}), RedactLine(a + " " + b + " " + c)} {
			if len(s) > MaxCommandBytes || !utf8.ValidString(s) {
				t.Fatalf("bad output %q", s)
			}
		}
		// Whatever surrounds it, a value given to a password option in
		// its own argument never comes through.
		const secret = "\u2603canary\u2603"
		if strings.Contains(a+b+c, "canary") {
			return
		}
		for _, args := range [][]string{
			{a, "--password", secret},
			{a, "--db-token=" + secret},
			{a, "API_KEY=" + secret, c},
			{a, "https://u:" + secret + "@h/", c},
		} {
			if got := RedactArgs(args); strings.Contains(got, secret) {
				t.Fatalf("%q leaked: %q", args, got)
			}
		}
	})
}
