package provider

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"

	"github.com/mrbagir/qxray/internal/config"
)

func TestRedisInspectPubSubAndStreams(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleFakeRESP(conn)
		}
	}()

	c := NewRedisClient(config.EnvProfile{Name: "dev", RedisAddr: ln.Addr().String()})
	snap, err := c.Inspect(
		context.Background(),
		[]string{"order:*"},
		[]string{"DOWNLOAD_EVENTS", "notify:*"},
		[]string{"orders:stream"},
		20,
	)
	if err != nil {
		t.Fatalf("Inspect failed: %v", err)
	}
	if !snap.Connected || len(snap.Keys) != 1 || snap.Keys[0] != "order:123" {
		t.Fatalf("unexpected keys snapshot: %+v", snap)
	}
	if len(snap.Channels) != 2 {
		t.Fatalf("expected 2 channel entries, got %+v", snap.Channels)
	}
	// Sorted alphabetically: DOWNLOAD_EVENTS (0), notify:email (2)
	if snap.Channels[0].Name != "DOWNLOAD_EVENTS" || snap.Channels[0].Subscribers != 0 {
		t.Fatalf("unexpected first channel: %+v", snap.Channels[0])
	}
	if snap.Channels[1].Name != "notify:email" || snap.Channels[1].Subscribers != 2 {
		t.Fatalf("unexpected second channel: %+v", snap.Channels[1])
	}
	if len(snap.Streams) != 1 || !snap.Streams[0].Exists || snap.Streams[0].Length != 42 || len(snap.Streams[0].Groups) != 1 {
		t.Fatalf("unexpected streams snapshot: %+v", snap.Streams)
	}
	grp := snap.Streams[0].Groups[0]
	if grp.Name != "workers" || grp.Consumers != 0 || grp.Pending != 12 || grp.Lag != 30 {
		t.Fatalf("unexpected stream group: %+v", grp)
	}
}

func handleFakeRESP(conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	for {
		args, err := readRESPCommand(r)
		if err != nil || len(args) == 0 {
			return
		}
		cmd := strings.ToUpper(args[0])
		switch cmd {
		case "HELLO":
			_, _ = conn.Write([]byte("-ERR unknown command 'HELLO'\r\n"))
		case "CLIENT":
			_, _ = conn.Write([]byte("+OK\r\n"))
		case "PING":
			_, _ = conn.Write([]byte("+PONG\r\n"))
		case "SCAN":
			_, _ = conn.Write([]byte("*2\r\n$1\r\n0\r\n*1\r\n$9\r\norder:123\r\n"))
		case "PUBSUB":
			sub := ""
			if len(args) > 1 {
				sub = strings.ToUpper(args[1])
			}
			if sub == "CHANNELS" {
				_, _ = conn.Write([]byte("*1\r\n$12\r\nnotify:email\r\n"))
			} else if sub == "NUMSUB" {
				var b strings.Builder
				fmt.Fprintf(&b, "*%d\r\n", (len(args)-2)*2)
				for _, ch := range args[2:] {
					cnt := 0
					if ch == "notify:email" {
						cnt = 2
					}
					fmt.Fprintf(&b, "$%d\r\n%s\r\n:%d\r\n", len(ch), ch, cnt)
				}
				_, _ = conn.Write([]byte(b.String()))
			}
		case "XLEN":
			_, _ = conn.Write([]byte(":42\r\n"))
		case "XINFO":
			_, _ = conn.Write([]byte("*1\r\n*10\r\n$4\r\nname\r\n$7\r\nworkers\r\n$9\r\nconsumers\r\n:0\r\n$7\r\npending\r\n:12\r\n$17\r\nlast-delivered-id\r\n$3\r\n1-0\r\n$3\r\nlag\r\n:30\r\n"))
		default:
			_, _ = conn.Write([]byte("+OK\r\n"))
		}
	}
}

func readRESPCommand(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimRight(line, "\r\n")
	if !strings.HasPrefix(line, "*") {
		return strings.Fields(line), nil
	}
	n, err := strconv.Atoi(line[1:])
	if err != nil {
		return nil, err
	}
	args := make([]string, 0, n)
	for range n {
		lenLine, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		sz, err := strconv.Atoi(strings.TrimRight(lenLine, "\r\n")[1:])
		if err != nil {
			return nil, err
		}
		buf := make([]byte, sz+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		args = append(args, string(buf[:sz]))
	}
	return args, nil
}
