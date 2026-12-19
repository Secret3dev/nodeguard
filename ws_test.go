package main

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
	"time"
)

type wsClient struct {
	t interface {
		Helper()
		Fatal(...any)
		Fatalf(string, ...any)
	}
	conn net.Conn
	br   *bufio.Reader
}

func (c *wsClient) send(op byte, p []byte) {
	c.t.Helper()
	if _, err := c.conn.Write(encodeFrame(op, p, true)); err != nil {
		c.t.Fatal(err)
	}
}

func (c *wsClient) sendFrame(fin bool, op byte, p []byte) {
	c.t.Helper()
	fr := encodeFrame(op, p, true)
	if !fin {
		fr[0] &^= 0x80
	}
	if _, err := c.conn.Write(fr); err != nil {
		c.t.Fatal(err)
	}
}

func (c *wsClient) read() (byte, []byte) {
	c.t.Helper()
	c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	f, err := readFrameHeader(c.br)
	if err != nil {
		c.t.Fatal("read frame:", err)
	}
	if f.masked {
		c.t.Fatal("server frame masked")
	}
	p := make([]byte, f.length)
	if _, err := io.ReadFull(c.br, p); err != nil {
		c.t.Fatal(err)
	}
	return f.opcode, p
}

func (c *wsClient) call(body string) map[string]any {
	c.t.Helper()
	c.send(opText, []byte(body))
	_, p := c.read()
	var out map[string]any
	if err := json.Unmarshal(p, &out); err != nil {
		c.t.Fatal("reply:", string(p), err)
	}
	return out
}
