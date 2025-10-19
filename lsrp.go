package lsrp

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

const (
	Magic        = "LSRP"
	MaxParamsLen = 1024
	MaxDataLen   = 1048576
	MagicLen     = 4
	HeaderLen    = MagicLen + 1 + 4 // magic + status + data_len
	MaxRetries   = 3
	RetryDelay   = 5 * time.Millisecond
)

// Response represents the server's response.
type Response struct {
	Status  byte
	Data    []byte
	DataLen uint32
}

// Client represents an LSRP client with a persistent TCP connection.
type Client struct {
	host string
	port int
	conn net.Conn
	mu   sync.Mutex
}

// NewClient creates a new LSRP client with a persistent connection.
func NewClient(host string, port int) (*Client, error) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, fmt.Sprintf("%d", port)), 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to %s:%d: %v", host, port, err)
	}
	return &Client{host: host, port: port, conn: conn}, nil
}

// Send sends a request to the LSRP server and returns the response, with retries on connection errors.
func (c *Client) Send(params string) (*Response, error) {
	paramsLen := len(params)
	if paramsLen > MaxParamsLen {
		return nil, fmt.Errorf("parameters length %d exceeds maximum %d", paramsLen, MaxParamsLen)
	}

	var lastErr error
	for attempt := 1; attempt <= MaxRetries; attempt++ {
		c.mu.Lock()

		// Check if connection is still alive
		if c.conn == nil {
			conn, err := net.DialTimeout("tcp", net.JoinHostPort(c.host, fmt.Sprintf("%d", c.port)), 5*time.Second)
			if err != nil {
				c.mu.Unlock()
				lastErr = fmt.Errorf("failed to reconnect to %s:%d (attempt %d): %v", c.host, c.port, attempt, err)
				if attempt == MaxRetries {
					return nil, lastErr
				}
				time.Sleep(RetryDelay)
				continue
			}
			c.conn = conn
		}

		// Prepare request: magic (4) + params_len (4) + params
		request := make([]byte, MagicLen+4+paramsLen)
		copy(request[:MagicLen], Magic)
		binary.BigEndian.PutUint32(request[MagicLen:], uint32(paramsLen))
		copy(request[MagicLen+4:], params)

		// Send request
		if _, err := c.conn.Write(request); err != nil {
			c.conn.Close()
			c.conn = nil
			c.mu.Unlock()
			lastErr = fmt.Errorf("failed to send request to %s:%d (attempt %d): %v", c.host, c.port, attempt, err)
			if attempt == MaxRetries {
				return nil, lastErr
			}
			time.Sleep(RetryDelay)
			continue
		}

		// Read header: magic (4) + status (1) + data_len (4)
		header := make([]byte, HeaderLen)
		if _, err := io.ReadFull(c.conn, header); err != nil {
			c.conn.Close()
			c.conn = nil
			c.mu.Unlock()
			lastErr = fmt.Errorf("failed to read header from %s:%d (attempt %d): %v", c.host, c.port, attempt, err)
			if attempt == MaxRetries {
				return nil, lastErr
			}
			time.Sleep(RetryDelay)
			continue
		}

		// Check magic
		if string(header[:MagicLen]) != Magic {
			c.conn.Close()
			c.conn = nil
			c.mu.Unlock()
			lastErr = fmt.Errorf("invalid magic in response from %s:%d (attempt %d)", c.host, c.port, attempt)
			if attempt == MaxRetries {
				return nil, lastErr
			}
			time.Sleep(RetryDelay)
			continue
		}

		response := &Response{
			Status: header[MagicLen],
		}
		dataLen := binary.BigEndian.Uint32(header[MagicLen+1:])
		if dataLen > MaxDataLen {
			c.conn.Close()
			c.conn = nil
			c.mu.Unlock()
			lastErr = fmt.Errorf("data length %d exceeds maximum %d from %s:%d (attempt %d)", dataLen, MaxDataLen, c.host, c.port, attempt)
			if attempt == MaxRetries {
				return nil, lastErr
			}
			time.Sleep(RetryDelay)
			continue
		}

		// Read data
		response.Data = make([]byte, dataLen)
		if _, err := io.ReadFull(c.conn, response.Data); err != nil {
			c.conn.Close()
			c.conn = nil
			c.mu.Unlock()
			lastErr = fmt.Errorf("failed to read data from %s:%d (attempt %d): %v", c.host, c.port, attempt, err)
			if attempt == MaxRetries {
				return nil, lastErr
			}
			time.Sleep(RetryDelay)
			continue
		}
		response.DataLen = dataLen

		c.mu.Unlock()
		return response, nil
	}

	return nil, lastErr
}

// Close closes the client's TCP connection.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		err := c.conn.Close()
		c.conn = nil
		return err
	}
	return nil
}
