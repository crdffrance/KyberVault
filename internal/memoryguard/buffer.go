package memoryguard

import (
	"io"
	"os"
	"unsafe"
)

// Buffer reserves its own pages so unlocking it cannot unlock a neighboring
// Go allocation. The release function wipes and unlocks those pages.
func Buffer(size int) (data []byte, release func()) {
	if size == 0 {
		return nil, func() {}
	}
	page := os.Getpagesize()
	span := (size + page - 1) / page * page
	backing := make([]byte, span+page-1)
	offset := int(uintptr(unsafe.Pointer(&backing[0])) % uintptr(page))
	start := (page - offset) % page
	pages := backing[start : start+span]
	locked := Lock(pages)
	return pages[:size:size], func() { Clear(pages, locked) }
}

// ReadSecret fills a bounded buffer and preserves source errors from the
// authenticated reader. A full buffer signals that the size limit was reached.
func ReadSecret(source io.Reader, buffer []byte) (int, error) {
	n := 0
	for n < len(buffer) {
		count, err := source.Read(buffer[n:])
		n += count
		if err == io.EOF {
			return n, nil
		}
		if err != nil {
			return n, err
		}
	}
	return n, nil
}
