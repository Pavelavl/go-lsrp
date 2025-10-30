package lsrp

import (
	"encoding/binary"
	"errors"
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
	HeaderLen    = MagicLen + 1 + 4 // magic + status + data_len
)

// Response represents the server's response.
type Response struct {
	Status  byte
	Data    []byte
	DataLen uint32
}

// Client represents an LSRP client.
type Client struct {
	host   string
	port   int
	dialer *net.Dialer
}

// NewClient creates a new LSRP client.
func NewClient(host string, port int) (*Client, error) {
	return &Client{
		host:   host,
		port:   port,
		dialer: &net.Dialer{Timeout: 5 * time.Second},
	}, nil
}

// Send sends a request to the LSRP server and returns the response.
func (c *Client) Send(params string) (*Response, error) {
	paramsLen := len(params)
	if paramsLen > MaxParamsLen {
		return nil, fmt.Errorf("parameters length %d exceeds maximum %d", paramsLen, MaxParamsLen)
	}

	// Connect
	conn, err := c.dialer.Dial("tcp", net.JoinHostPort(c.host, fmt.Sprintf("%d", c.port)))
	if err != nil {
		return nil, fmt.Errorf("failed to connect to %s:%d: %v", c.host, c.port, err)
	}
	defer conn.Close()

	// Prepare request
	request := make([]byte, MagicLen+4+paramsLen)
	copy(request[:MagicLen], Magic)
	binary.BigEndian.PutUint32(request[MagicLen:], uint32(paramsLen))
	copy(request[MagicLen+4:], params)

	// Send request
	if _, err := conn.Write(request); err != nil {
		return nil, fmt.Errorf("failed to send request to %s:%d: %v", c.host, c.port, err)
	}

	// Read header
	header := make([]byte, HeaderLen)
	if _, err := io.ReadFull(conn, header); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, fmt.Errorf("unexpected EOF while reading header from %s:%d: %v", c.host, c.port, err)
		}
		return nil, fmt.Errorf("failed to read header from %s:%d: %v", c.host, c.port, err)
	}

	// Check magic
	if string(header[:MagicLen]) != Magic {
		return nil, fmt.Errorf("invalid magic in response from %s:%d", c.host, c.port)
	}

	// Parse response header
	response := &Response{
		Status: header[MagicLen],
	}
	dataLen := binary.BigEndian.Uint32(header[MagicLen+1:])
	if dataLen > MaxDataLen {
		return nil, fmt.Errorf("data length %d exceeds maximum %d from %s:%d", dataLen, MaxDataLen, c.host, c.port)
	}

	// Read data
	response.Data = make([]byte, dataLen)
	response.DataLen = dataLen
	if dataLen > 0 {
		if _, err := io.ReadFull(conn, response.Data); err != nil {
			return nil, fmt.Errorf("failed to read data from %s:%d: %v", c.host, c.port, err)
		}
	}

	return response, nil
}

// Close is a no-op for compatibility, since there's no connection pool.
func (c *Client) Close() error {
	return nil
}
