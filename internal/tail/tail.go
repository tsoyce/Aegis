// Package tail читает хвост растущего файла и переживает ротацию логов.
//
// Без inotify: опрос раз в полсекунды. Для десятков файлов логов это
// доли процента CPU и ни одной зависимости.
package tail

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"syscall"
	"time"
)

// Follow шлёт строки файла path в out, пока ctx жив.
// fromStart=false — начать с конца (обычный режим агента).
func Follow(ctx context.Context, path string, fromStart bool, poll time.Duration, out chan<- string) error {
	if poll <= 0 {
		poll = 500 * time.Millisecond
	}
	var (
		f    *os.File
		r    *bufio.Reader
		ino  uint64
		off  int64
		part []byte
	)
	open := func(seekEnd bool) error {
		nf, err := os.Open(path)
		if err != nil {
			return err
		}
		st, err := nf.Stat()
		if err != nil {
			nf.Close()
			return err
		}
		if f != nil {
			f.Close()
		}
		f, ino, off, part = nf, inode(st), 0, nil
		if seekEnd {
			off, _ = f.Seek(0, io.SeekEnd)
		}
		r = bufio.NewReaderSize(f, 64<<10)
		return nil
	}
	if err := open(!fromStart); err != nil {
		return err
	}
	defer func() { f.Close() }()

	t := time.NewTicker(poll)
	defer t.Stop()
	for {
		// Дочитать всё, что есть.
		for {
			line, err := r.ReadSlice('\n')
			if len(line) > 0 {
				off += int64(len(line))
				if line[len(line)-1] == '\n' {
					s := string(append(part, line[:len(line)-1]...))
					part = nil
					select {
					case out <- s:
					case <-ctx.Done():
						return nil
					}
					continue
				}
				part = append(part, line...)
			}
			if errors.Is(err, bufio.ErrBufferFull) {
				part = append(part, line...)
				continue
			}
			break
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
		st, err := os.Stat(path)
		if err != nil {
			continue // файл переименован, нового ещё нет
		}
		if inode(st) != ino || st.Size() < off {
			// Ротация: дочитали старый, открываем новый с начала.
			if err := open(false); err != nil {
				continue
			}
		}
	}
}

func inode(fi os.FileInfo) uint64 {
	if s, ok := fi.Sys().(*syscall.Stat_t); ok {
		return s.Ino
	}
	return 0
}
