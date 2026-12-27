//go:build lab

package e2e

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func (f *fleet) terminal(t *testing.T, id string) (*websocket.Conn, int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ws, res, err := websocket.Dial(ctx, origin+"/api/v1/terminal/"+id, &websocket.DialOptions{
		HTTPClient: &http.Client{Transport: f.http.Transport, Jar: f.http.Jar},
		HTTPHeader: http.Header{"Origin": {origin}},
	})
	status := 0
	if res != nil {
		status = res.StatusCode
	}
	return ws, status, err
}

// type_ runs a command in a terminal and returns what came back until the
// marker, or why the session ended.
func typed(ws *websocket.Conn, command string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if command != "" {
		if err := ws.Write(ctx, websocket.MessageBinary, []byte(command+"; echo wle2e-$((40+2))\n")); err != nil {
			return "", err
		}
	}
	var got strings.Builder
	for !strings.Contains(got.String(), "wle2e-42") {
		_, b, err := ws.Read(ctx)
		if err != nil {
			return got.String(), err
		}
		got.Write(b)
	}
	return got.String(), nil
}

func (f *fleet) openTerminal(t *testing.T, server, user string) string {
	t.Helper()
	_, c := f.approve(t, "terminal.open", map[string]any{"server_id": f.ids[server], "user": user})
	if c.TerminalID == "" {
		t.Fatalf("no terminal id: %+v", c)
	}
	return c.TerminalID
}

func Test07Terminal(t *testing.T) {
	f := need(t)
	f.enforce(t)

	// Prepared now, completed after it has run out.
	stale, err := f.prepare(t, "terminal.open", map[string]any{"server_id": f.ids["db"], "user": "root"})
	if err != nil {
		t.Fatal(err)
	}
	staleAt := time.Now()

	// db runs ssh.service, web the socket-activated sshd; web is reached by
	// nothing but its agent's tunnel.
	for _, server := range []string{"db", "web"} {
		t.Run("root on "+server, func(t *testing.T) {
			start := time.Now()
			id := f.openTerminal(t, server, "root")
			ws, status, err := f.terminal(t, id)
			if err != nil {
				t.Fatalf("connect: %d %v", status, err)
			}
			defer ws.CloseNow()
			out, err := typed(ws, "id -un; hostname; echo $SSH_CONNECTION")
			if err != nil {
				t.Fatalf("session: %v %q", err, out)
			}
			t.Logf("shell after %v:\n%s", time.Since(start).Round(10*time.Millisecond), out)
			if !strings.Contains(out, "root\r\n") {
				t.Errorf("not root: %q", out)
			}
			if again, status, err := f.terminal(t, id); err == nil {
				out, err := typed(again, "id -un")
				again.CloseNow()
				if err == nil {
					t.Errorf("a second connection got a shell: %q", out)
				}
			} else {
				t.Logf("second use refused: %d %v", status, err)
			}
			_, _ = typed(ws, "exit")
			if again, status, err := f.terminal(t, id); err == nil {
				again.CloseNow()
				t.Error("the session ID still opens after the session ended")
			} else {
				t.Logf("use after the end refused: %d", status)
			}
			log := must(t, server, "journalctl --no-pager -o cat _COMM=sshd _COMM=sshd-session | grep -i accepted | tail -2")
			t.Logf("sshd: %s", log)
		})
	}

	t.Run("wrong user", func(t *testing.T) {
		if _, err := f.prepare(t, "terminal.open", map[string]any{"server_id": f.ids["db"], "user": "-oProxyCommand=x"}); err == nil {
			t.Error("an option as a user name was accepted")
		}
		id := f.openTerminal(t, "db", "nosuchuser")
		ws, status, err := f.terminal(t, id)
		if err != nil {
			t.Logf("refused: %d %v", status, err)
			return
		}
		defer ws.CloseNow()
		if out, err := typed(ws, "id -un"); err == nil {
			t.Errorf("a user that does not exist got a shell: %q", out)
		} else {
			t.Logf("the browser is told: %v", err)
		}
	})

	t.Run("not used in time", func(t *testing.T) {
		id := f.openTerminal(t, "db", "root")
		time.Sleep(35 * time.Second)
		ws, status, err := f.terminal(t, id)
		if err == nil {
			out, err := typed(ws, "id -un")
			ws.CloseNow()
			if err == nil {
				t.Errorf("an unused session opened after 35s: %q", out)
			}
			return
		}
		t.Logf("refused after 35s: %d", status)
	})

	t.Run("expired approval", func(t *testing.T) {
		time.Sleep(time.Until(staleAt.Add(5*time.Minute + 5*time.Second)))
		_, err := f.complete(t, stale)
		if err == nil {
			t.Fatal("an approval older than five minutes was accepted")
		}
		t.Logf("refused: %v", err)
	})
}
