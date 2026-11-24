package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// RedactedPlaceholder replaces accidentally printed secret values when --redact-output is active.
	RedactedPlaceholder = "[REDACTED:VAULT-ZERO]"

	// MinRedactLength prevents short trivial values (e.g., "1", "dev") from corrupting normal output.
	MinRedactLength = 4
)

// RunOptions configures zero-disk in-memory secret injection into a child process.
type RunOptions struct {
	Command      []string
	Secrets      map[string]string
	BaseEnv      []string
	Dir          string
	RedactOutput bool
	Stdin        io.Reader
	Stdout       io.Writer
	Stderr       io.Writer
}

// RunResult reports exit status and redaction telemetry from a child execution.
type RunResult struct {
	ExitCode      int
	InjectedCount int
	RedactedCount int64
	Duration      time.Duration
}

// MergeEnv overlays secret key-value pairs onto a base environment slice strictly in RAM.
// On Windows, key matching is case-insensitive to match Win32 environment semantics.
func MergeEnv(base []string, secrets map[string]string) []string {
	normalizeKey := func(k string) string {
		if runtime.GOOS == "windows" {
			return strings.ToUpper(k)
		}
		return k
	}

	overrideSet := make(map[string]string, len(secrets))
	for k, v := range secrets {
		overrideSet[normalizeKey(k)] = v
	}

	merged := make([]string, 0, len(base)+len(secrets))
	seen := make(map[string]struct{}, len(base)+len(secrets))

	for _, kv := range base {
		eqIdx := strings.IndexByte(kv, '=')
		if eqIdx <= 0 {
			merged = append(merged, kv)
			continue
		}
		k := kv[:eqIdx]
		nk := normalizeKey(k)
		if _, replaced := overrideSet[nk]; replaced {
			// Skip old value; secret override will be appended cleanly below.
			continue
		}
		if _, dup := seen[nk]; dup {
			continue
		}
		seen[nk] = struct{}{}
		merged = append(merged, kv)
	}

	// Deterministic ordering for appended injected secrets.
	keys := make([]string, 0, len(secrets))
	for k := range secrets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		merged = append(merged, k+"="+secrets[k])
	}
	return merged
}

// RedactingWriter wraps an io.Writer and scrubs any occurrence of registered secrets,
// including secrets split across adjacent Write chunks, using a sliding tail buffer.
type RedactingWriter struct {
	mu           sync.Mutex
	dst          io.Writer
	secrets      [][]byte
	maxSecretLen int
	tail         []byte
	counter      *atomic.Int64
}

// NewRedactingWriter creates a streaming redactor for the provided secret values.
func NewRedactingWriter(dst io.Writer, values []string, counter *atomic.Int64) *RedactingWriter {
	seen := make(map[string]struct{}, len(values))
	filtered := make([]string, 0, len(values))
	for _, v := range values {
		if len(v) < MinRedactLength {
			continue
		}
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			filtered = append(filtered, v)
		}
	}
	// Longest secrets first so shorter substrings cannot split a longer secret match.
	sort.Slice(filtered, func(i, j int) bool {
		if len(filtered[i]) != len(filtered[j]) {
			return len(filtered[i]) > len(filtered[j])
		}
		return filtered[i] < filtered[j]
	})

	secretBytes := make([][]byte, len(filtered))
	maxLen := 0
	for i, s := range filtered {
		secretBytes[i] = []byte(s)
		if len(s) > maxLen {
			maxLen = len(s)
		}
	}
	if counter == nil {
		counter = &atomic.Int64{}
	}
	return &RedactingWriter{
		dst:          dst,
		secrets:      secretBytes,
		maxSecretLen: maxLen,
		counter:      counter,
	}
}

// Write filters p through the streaming secret scrubber.
func (w *RedactingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if len(w.secrets) == 0 {
		return w.dst.Write(p)
	}

	buf := make([]byte, 0, len(w.tail)+len(p))
	buf = append(buf, w.tail...)
	buf = append(buf, p...)

	scrubbed := w.scrubAll(buf)

	keep := w.maxSecretLen - 1
	if keep < 0 {
		keep = 0
	}
	if len(scrubbed) <= keep {
		w.tail = append(w.tail[:0], scrubbed...)
		return len(p), nil
	}

	emit := scrubbed[:len(scrubbed)-keep]
	w.tail = append(w.tail[:0], scrubbed[len(scrubbed)-keep:]...)

	if len(emit) > 0 {
		if _, err := w.dst.Write(emit); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// Flush scrubs and writes any remaining buffered bytes at stream EOF.
func (w *RedactingWriter) Flush() error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if len(w.tail) == 0 {
		return nil
	}
	scrubbed := w.scrubAll(w.tail)
	w.tail = w.tail[:0]
	if len(scrubbed) == 0 {
		return nil
	}
	_, err := w.dst.Write(scrubbed)
	return err
}

func (w *RedactingWriter) scrubAll(data []byte) []byte {
	placeholder := []byte(RedactedPlaceholder)
	out := data
	for _, sec := range w.secrets {
		count := bytes.Count(out, sec)
		if count > 0 {
			out = bytes.ReplaceAll(out, sec, placeholder)
			w.counter.Add(int64(count))
		}
	}
	return out
}

// Execute spawns opts.Command with opts.Secrets injected strictly via process memory.
// Zero temporary or .env files are written to disk.
func Execute(ctx context.Context, opts RunOptions) (*RunResult, error) {
	if len(opts.Command) == 0 {
		return nil, errors.New("no command provided to execute")
	}

	start := time.Now()
	baseEnv := opts.BaseEnv
	if baseEnv == nil {
		baseEnv = os.Environ()
	}

	cmd := exec.CommandContext(ctx, opts.Command[0], opts.Command[1:]...)
	cmd.Dir = opts.Dir
	cmd.Env = MergeEnv(baseEnv, opts.Secrets)
	cmd.Stdin = opts.Stdin

	stdout := opts.Stdout
	if stdout == nil {
		stdout = os.Stdout
	}
	stderr := opts.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}

	var redactCount atomic.Int64
	var outRedactor, errRedactor *RedactingWriter

	if opts.RedactOutput && len(opts.Secrets) > 0 {
		vals := make([]string, 0, len(opts.Secrets))
		for _, v := range opts.Secrets {
			vals = append(vals, v)
		}
		outRedactor = NewRedactingWriter(stdout, vals, &redactCount)
		errRedactor = NewRedactingWriter(stderr, vals, &redactCount)
		cmd.Stdout = outRedactor
		cmd.Stderr = errRedactor
	} else {
		cmd.Stdout = stdout
		cmd.Stderr = stderr
	}

	runErr := cmd.Run()

	if outRedactor != nil {
		_ = outRedactor.Flush()
	}
	if errRedactor != nil {
		_ = errRedactor.Flush()
	}

	res := &RunResult{
		ExitCode:      0,
		InjectedCount: len(opts.Secrets),
		RedactedCount: redactCount.Load(),
		Duration:      time.Since(start),
	}

	if runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
			return res, nil
		}
		return nil, fmt.Errorf("execute command %q: %w", opts.Command[0], runErr)
	}
	return res, nil
}
