package lsrp

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"
)

const (
	Magic        = "LSRP"
	MaxParamsLen = 1024
	MaxDataLen   = 1048576
	MagicLen     = 4
	HeaderLen    = MagicLen + 1 + 4
)

type Response struct {
	Status  byte
	Data    []byte
	DataLen uint32
}

type Client struct {
	addr   string
	dialer *net.Dialer
}

func NewClient(host string, port int) (*Client, error) {
	return &Client{
		addr: fmt.Sprintf("%s:%d", host, port),
		dialer: &net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: -1, // Отключаем TCP keep-alive
		},
	}, nil
}

func (c *Client) Send(params string) (*Response, error) {
	paramsLen := len(params)
	if paramsLen > MaxParamsLen {
		return nil, fmt.Errorf("parameters length %d exceeds maximum %d", paramsLen, MaxParamsLen)
	}

	// Connect
	conn, err := c.dialer.Dial("tcp", c.addr)
	if err != nil {
		return nil, fmt.Errorf("failed to connect: %v", err)
	}
	defer conn.Close()

	// Отключаем алгоритм Nagle для снижения latency
	if tcpConn, ok := conn.(*net.TCPConn); ok {
		tcpConn.SetNoDelay(true)
	}

	// Prepare request (одна аллокация)
	reqLen := MagicLen + 4 + paramsLen
	request := make([]byte, reqLen)
	copy(request, Magic)
	binary.BigEndian.PutUint32(request[MagicLen:], uint32(paramsLen))
	copy(request[MagicLen+4:], params)

	// Send request (одна операция)
	if _, err := conn.Write(request); err != nil {
		return nil, fmt.Errorf("failed to send: %v", err)
	}

	// Read header (одна операция)
	header := make([]byte, HeaderLen)
	if _, err := io.ReadFull(conn, header); err != nil {
		return nil, fmt.Errorf("failed to read header: %v", err)
	}

	// Check magic (быстрое сравнение байтов)
	if header[0] != 'L' || header[1] != 'S' || header[2] != 'R' || header[3] != 'P' {
		return nil, fmt.Errorf("invalid magic")
	}

	// Parse response
	status := header[MagicLen]
	dataLen := binary.BigEndian.Uint32(header[MagicLen+1:])

	if dataLen > MaxDataLen {
		return nil, fmt.Errorf("data length %d exceeds maximum", dataLen)
	}

	// Read data (одна операция)
	data := make([]byte, dataLen)
	if dataLen > 0 {
		if _, err := io.ReadFull(conn, data); err != nil {
			return nil, fmt.Errorf("failed to read data: %v", err)
		}
	}

	return &Response{
		Status:  status,
		Data:    data,
		DataLen: dataLen,
	}, nil
}

func (c *Client) Close() error {
	return nil
}
