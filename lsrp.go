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
	MaxIdleConns = 2                // Match http.Client default
	ConnIdleTime = 30 * time.Second // Idle connection timeout
)

// Response represents the server's response.
type Response struct {
	Status  byte
	Data    []byte
	DataLen uint32
}

// Client represents an LSRP client with a connection pool.
type Client struct {
	host      string
	port      int
	dialer    *net.Dialer
	transport *connPool
	closed    bool
	mu        sync.Mutex
}

// connPool manages a pool of TCP connections.
type connPool struct {
	conns    chan *pooledConn
	idleTime time.Duration
}

// pooledConn wraps a connection with last-used time.
type pooledConn struct {
	conn     net.Conn
	lastUsed time.Time
}

// NewClient creates a new LSRP client with a connection pool.
func NewClient(host string, port int) (*Client, error) {
	client := &Client{
		host:   host,
		port:   port,
		dialer: &net.Dialer{Timeout: 5 * time.Second},
		transport: &connPool{
			conns:    make(chan *pooledConn, MaxIdleConns),
			idleTime: ConnIdleTime,
		},
	}
	go client.cleanupIdleConns()
	return client, nil
}

// cleanupIdleConns closes idle connections periodically.
func (c *Client) cleanupIdleConns() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return
		}
		idleConns := make([]*pooledConn, 0, MaxIdleConns)
		closeConns := make([]*pooledConn, 0)
		for i := 0; i < cap(c.transport.conns); i++ {
			select {
			case conn := <-c.transport.conns:
				if time.Since(conn.lastUsed) > c.transport.idleTime {
					closeConns = append(closeConns, conn)
				} else {
					idleConns = append(idleConns, conn)
				}
			default:
			}
		}
		for _, conn := range idleConns {
			select {
			case c.transport.conns <- conn:
			default:
			}
		}
		for _, conn := range closeConns {
			conn.conn.Close()
		}
		c.mu.Unlock()
	}
}

// getConn retrieves or creates a connection.
func (c *Client) getConn() (net.Conn, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, fmt.Errorf("client is closed")
	}
	var conn *pooledConn
	select {
	case conn = <-c.transport.conns:
	default:
		newConn, err := c.dialer.Dial("tcp", net.JoinHostPort(c.host, fmt.Sprintf("%d", c.port)))
		if err != nil {
			c.mu.Unlock()
			return nil, fmt.Errorf("failed to connect to %s:%d: %v", c.host, c.port, err)
		}
		conn = &pooledConn{conn: newConn, lastUsed: time.Now()}
	}
	c.mu.Unlock()
	return conn.conn, nil
}

// putConn returns a connection to the pool or closes it.
func (c *Client) putConn(conn net.Conn) {
	c.mu.Lock()
	if c.closed {
		conn.Close()
		c.mu.Unlock()
		return
	}
	select {
	case c.transport.conns <- &pooledConn{conn: conn, lastUsed: time.Now()}:
	default:
		conn.Close()
	}
	c.mu.Unlock()
}

// Send sends a request to the LSRP server and returns the response.
func (c *Client) Send(params string) (*Response, error) {
	paramsLen := len(params)
	if paramsLen > MaxParamsLen {
		return nil, fmt.Errorf("parameters length %d exceeds maximum %d", paramsLen, MaxParamsLen)
	}

	// Get connection
	conn, err := c.getConn()
	if err != nil {
		return nil, err
	}

	// Prepare request
	request := make([]byte, MagicLen+4+paramsLen)
	copy(request[:MagicLen], Magic)
	binary.BigEndian.PutUint32(request[MagicLen:], uint32(paramsLen))
	copy(request[MagicLen+4:], params)

	// Send request
	if _, err := conn.Write(request); err != nil {
		conn.Close()
		return nil, fmt.Errorf("failed to send request to %s:%d: %v", c.host, c.port, err)
	}

	// Read header
	header := make([]byte, HeaderLen)
	if _, err := io.ReadFull(conn, header); err != nil {
		conn.Close()
		return nil, fmt.Errorf("failed to read header from %s:%d: %v", c.host, c.port, err)
	}

	// Check magic
	if string(header[:MagicLen]) != Magic {
		conn.Close()
		return nil, fmt.Errorf("invalid magic in response from %s:%d", c.host, c.port)
	}

	response := &Response{
		Status: header[MagicLen],
	}
	dataLen := binary.BigEndian.Uint32(header[MagicLen+1:])
	if dataLen > MaxDataLen {
		conn.Close()
		return nil, fmt.Errorf("data length %d exceeds maximum %d from %s:%d", dataLen, MaxDataLen, c.host, c.port)
	}

	// Read data
	response.Data = make([]byte, dataLen)
	if _, err := io.ReadFull(conn, response.Data); err != nil {
		conn.Close()
		return nil, fmt.Errorf("failed to read data from %s:%d: %v", c.host, c.port, err)
	}
	response.DataLen = dataLen

	// Return connection to pool
	c.putConn(conn)
	return response, nil
}

// Close closes all connections in the pool.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	close(c.transport.conns)
	for conn := range c.transport.conns {
		conn.conn.Close()
	}
	return nil
}
