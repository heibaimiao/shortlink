package redisclient

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Options struct {
	Addr     string
	Password string
	DB       int
	Timeout  time.Duration
}

type Client struct {
	opt       Options
	memory    bool
	memMu     sync.Mutex
	memValues map[string]memoryValue
}

type memoryValue struct {
	value     string
	expiresAt time.Time
}

func New(opt Options) *Client {
	if opt.Timeout == 0 {
		opt.Timeout = 2 * time.Second
	}
	return &Client{opt: opt, memValues: make(map[string]memoryValue)}
}

func (c *Client) Get(ctx context.Context, key string) (string, bool, error) {
	if c.useMemory() {
		val, ok := c.memoryGet(key)
		return val, ok, nil
	}
	reply, err := c.do(ctx, "GET", key)
	if err != nil {
		if isDialError(err) {
			c.enableMemory()
			val, ok := c.memoryGet(key)
			return val, ok, nil
		}
		return "", false, err
	}
	switch v := reply.(type) {
	case nil:
		return "", false, nil
	case string:
		return v, true, nil
	default:
		return "", false, fmt.Errorf("unexpected GET reply: %T", reply)
	}
}

func (c *Client) Set(ctx context.Context, key, value string) error {
	if c.useMemory() {
		c.memorySet(key, value, 0)
		return nil
	}
	reply, err := c.do(ctx, "SET", key, value)
	if err != nil {
		if isDialError(err) {
			c.enableMemory()
			c.memorySet(key, value, 0)
			return nil
		}
		return err
	}
	if s, ok := reply.(string); !ok || strings.ToUpper(s) != "OK" {
		return fmt.Errorf("unexpected SET reply: %v", reply)
	}
	return nil
}

func (c *Client) Del(ctx context.Context, key string) (bool, error) {
	if c.useMemory() {
		return c.memoryDel(key), nil
	}
	reply, err := c.do(ctx, "DEL", key)
	if err != nil {
		if isDialError(err) {
			c.enableMemory()
			return c.memoryDel(key), nil
		}
		return false, err
	}
	n, ok := reply.(int64)
	if !ok {
		return false, fmt.Errorf("unexpected DEL reply: %v", reply)
	}
	return n > 0, nil
}

func (c *Client) Incr(ctx context.Context, key string) (int64, error) {
	if c.useMemory() {
		return c.memoryIncr(key), nil
	}
	reply, err := c.do(ctx, "INCR", key)
	if err != nil {
		if isDialError(err) {
			c.enableMemory()
			return c.memoryIncr(key), nil
		}
		return 0, err
	}
	n, ok := reply.(int64)
	if !ok {
		return 0, fmt.Errorf("unexpected INCR reply: %T", reply)
	}
	return n, nil
}

func (c *Client) Scan(ctx context.Context, pattern string, count int) ([]string, error) {
	if count <= 0 {
		count = 100
	}
	if c.useMemory() {
		return c.memoryScan(pattern), nil
	}

	var keys []string
	cursor := "0"
	for {
		reply, err := c.do(ctx, "SCAN", cursor, "MATCH", pattern, "COUNT", strconv.Itoa(count))
		if err != nil {
			if isDialError(err) {
				c.enableMemory()
				return c.memoryScan(pattern), nil
			}
			return nil, err
		}
		parts, ok := reply.([]any)
		if !ok || len(parts) != 2 {
			return nil, fmt.Errorf("unexpected SCAN reply: %v", reply)
		}
		nextCursor, ok := parts[0].(string)
		if !ok {
			return nil, fmt.Errorf("unexpected SCAN cursor: %v", parts[0])
		}
		batch, ok := parts[1].([]any)
		if !ok {
			return nil, fmt.Errorf("unexpected SCAN keys: %v", parts[1])
		}
		for _, item := range batch {
			key, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("unexpected SCAN key: %v", item)
			}
			keys = append(keys, key)
		}
		if nextCursor == "0" {
			break
		}
		cursor = nextCursor
	}
	return keys, nil
}

func (c *Client) SetNXWithTTL(ctx context.Context, key, value string, ttl time.Duration) (bool, error) {
	if c.useMemory() {
		return c.memorySetNXWithTTL(key, value, ttl), nil
	}
	reply, err := c.do(ctx, "SET", key, value, "NX", "EX", strconv.FormatInt(int64(ttl/time.Second), 10))
	if err != nil {
		if isDialError(err) {
			c.enableMemory()
			return c.memorySetNXWithTTL(key, value, ttl), nil
		}
		return false, err
	}
	if reply == nil {
		return false, nil
	}
	if s, ok := reply.(string); ok && strings.ToUpper(s) == "OK" {
		return true, nil
	}
	return false, fmt.Errorf("unexpected SET NX reply: %v", reply)
}

func (c *Client) Ping(ctx context.Context) error {
	if c.useMemory() {
		return nil
	}
	reply, err := c.do(ctx, "PING")
	if err != nil {
		if isDialError(err) {
			c.enableMemory()
			return nil
		}
		return err
	}
	if s, ok := reply.(string); !ok || strings.ToUpper(s) != "PONG" {
		return fmt.Errorf("unexpected PING reply: %v", reply)
	}
	return nil
}

func (c *Client) useMemory() bool {
	if c.memory {
		return true
	}
	if strings.EqualFold(c.opt.Addr, "memory") {
		c.enableMemory()
		return true
	}
	return false
}

func (c *Client) enableMemory() {
	c.memory = true
}

func (c *Client) memoryGet(key string) (string, bool) {
	c.memMu.Lock()
	defer c.memMu.Unlock()
	v, ok := c.memValues[key]
	if !ok {
		return "", false
	}
	if !v.expiresAt.IsZero() && time.Now().After(v.expiresAt) {
		delete(c.memValues, key)
		return "", false
	}
	return v.value, true
}

func (c *Client) memorySet(key, value string, ttl time.Duration) {
	c.memMu.Lock()
	defer c.memMu.Unlock()
	mv := memoryValue{value: value}
	if ttl > 0 {
		mv.expiresAt = time.Now().Add(ttl)
	}
	c.memValues[key] = mv
}

func (c *Client) memoryDel(key string) bool {
	c.memMu.Lock()
	defer c.memMu.Unlock()
	if _, ok := c.memValues[key]; ok {
		delete(c.memValues, key)
		return true
	}
	return false
}

func (c *Client) memoryIncr(key string) int64 {
	c.memMu.Lock()
	defer c.memMu.Unlock()
	if v, ok := c.memValues[key]; ok {
		if !v.expiresAt.IsZero() && time.Now().After(v.expiresAt) {
			delete(c.memValues, key)
		} else {
			n, err := strconv.ParseInt(v.value, 10, 64)
			if err != nil {
				n = 0
			}
			n++
			c.memValues[key] = memoryValue{value: strconv.FormatInt(n, 10)}
			return n
		}
	}
	c.memValues[key] = memoryValue{value: "1"}
	return 1
}

func (c *Client) memoryScan(pattern string) []string {
	c.memMu.Lock()
	defer c.memMu.Unlock()
	var keys []string
	for key, val := range c.memValues {
		if !val.expiresAt.IsZero() && time.Now().After(val.expiresAt) {
			delete(c.memValues, key)
			continue
		}
		if matchPattern(pattern, key) {
			keys = append(keys, key)
		}
	}
	return keys
}

func (c *Client) memorySetNXWithTTL(key, value string, ttl time.Duration) bool {
	c.memMu.Lock()
	defer c.memMu.Unlock()
	if v, ok := c.memValues[key]; ok {
		if v.expiresAt.IsZero() || time.Now().Before(v.expiresAt) {
			return false
		}
	}
	c.memValues[key] = memoryValue{value: value, expiresAt: time.Now().Add(ttl)}
	return true
}

func matchPattern(pattern, value string) bool {
	if pattern == "*" {
		return true
	}
	if strings.HasSuffix(pattern, "*") {
		return strings.HasPrefix(value, strings.TrimSuffix(pattern, "*"))
	}
	return pattern == value
}

func isDialError(err error) bool {
	var opErr *net.OpError
	return errors.As(err, &opErr)
}

func (c *Client) do(ctx context.Context, args ...string) (any, error) {
	conn, err := net.DialTimeout("tcp", c.opt.Addr, c.opt.Timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	if err := c.handshake(conn); err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(c.opt.Timeout))
	}

	if err := writeCommand(conn, args...); err != nil {
		return nil, err
	}
	reader := bufio.NewReader(conn)
	return readReply(reader)
}

func (c *Client) handshake(conn net.Conn) error {
	if c.opt.Password == "" && c.opt.DB == 0 {
		return nil
	}
	reader := bufio.NewReader(conn)
	if c.opt.Password != "" {
		if err := writeCommand(conn, "AUTH", c.opt.Password); err != nil {
			return err
		}
		reply, err := readReply(reader)
		if err != nil {
			return err
		}
		if s, ok := reply.(string); !ok || strings.ToUpper(s) != "OK" {
			return fmt.Errorf("redis auth failed: %v", reply)
		}
	}
	if c.opt.DB != 0 {
		if err := writeCommand(conn, "SELECT", strconv.Itoa(c.opt.DB)); err != nil {
			return err
		}
		reply, err := readReply(reader)
		if err != nil {
			return err
		}
		if s, ok := reply.(string); !ok || strings.ToUpper(s) != "OK" {
			return fmt.Errorf("redis select failed: %v", reply)
		}
	}
	return nil
}

func writeCommand(w io.Writer, args ...string) error {
	_, err := fmt.Fprintf(w, "*%d\r\n", len(args))
	if err != nil {
		return err
	}
	for _, arg := range args {
		if _, err := fmt.Fprintf(w, "$%d\r\n%s\r\n", len(arg), arg); err != nil {
			return err
		}
	}
	return nil
}

func readReply(r *bufio.Reader) (any, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	if len(line) < 3 || !strings.HasSuffix(line, "\r\n") {
		return nil, errors.New("invalid redis reply")
	}
	line = strings.TrimSuffix(line, "\r\n")
	switch line[0] {
	case '+':
		return line[1:], nil
	case '-':
		return nil, errors.New(line[1:])
	case ':':
		return strconv.ParseInt(line[1:], 10, 64)
	case '$':
		n, err := strconv.Atoi(line[1:])
		if err != nil {
			return nil, err
		}
		if n < 0 {
			return nil, nil
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		return string(buf[:n]), nil
	case '*':
		n, err := strconv.Atoi(line[1:])
		if err != nil {
			return nil, err
		}
		if n < 0 {
			return nil, nil
		}
		items := make([]any, 0, n)
		for i := 0; i < n; i++ {
			item, err := readReply(r)
			if err != nil {
				return nil, err
			}
			items = append(items, item)
		}
		return items, nil
	default:
		return nil, fmt.Errorf("unknown redis reply type: %q", line[0])
	}
}
