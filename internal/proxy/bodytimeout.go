package proxy

import (
	"errors"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"
)

// limitBodyReadTime gives the client timeout to send its request body. Without it, a client
// could hold a connection, and the service request behind it, open by sending its body a byte
// at a time. Slow answers and long downloads are not cut off: once the body is read, the
// server lifts the deadline itself to watch for the client going away.
func limitBodyReadTime(writer http.ResponseWriter, request *http.Request, timeout time.Duration) {
	if timeout <= 0 || request.ContentLength == 0 {
		return
	}
	if err := http.NewResponseController(writer).SetReadDeadline(time.Now().Add(timeout)); err != nil {
		// ErrNotSupported means the writer has no connection behind it, as with a test
		// recorder: there is nothing to limit.
		if !errors.Is(err, http.ErrNotSupported) {
			slog.WarnContext(request.Context(), "could not limit the request body read time", "error", err)
		}
		return
	}
	request.Body = &clientBody{ReadCloser: request.Body}
}

// clientBody remembers a failed read of the request body, so that the error handler can tell
// a slow client from an unavailable service.
type clientBody struct {
	io.ReadCloser

	// The transport reads the body on its own goroutine.
	mutex  sync.Mutex
	failed error
}

func (body *clientBody) Read(buffer []byte) (int, error) {
	count, err := body.ReadCloser.Read(buffer)
	if err != nil && !errors.Is(err, io.EOF) {
		body.mutex.Lock()
		body.failed = err
		body.mutex.Unlock()
	}
	return count, err
}

func (body *clientBody) readError() error {
	body.mutex.Lock()
	defer body.mutex.Unlock()
	return body.failed
}
