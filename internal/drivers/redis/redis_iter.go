package redis

import (
	"github.com/sandclave/sandclave/internal/core/memory"
)

type sliceIter struct {
	table  string
	keys   []string
	idx    int
	limit  int
	used   int
	rec    memory.Record
	handle *Handle
	err    error
	done   bool
}

func (it *sliceIter) Next() bool {
	if it.done || it.err != nil {
		return false
	}
	if it.limit > 0 && it.used >= it.limit {
		it.done = true
		return false
	}
	for it.idx < len(it.keys) {
		key := it.keys[it.idx]
		it.idx++
		v, found, err := it.handle.Get(it.table, key)
		if err != nil {
			it.err = err
			return false
		}
		if !found {
			continue
		}
		it.used++
		it.rec = memory.Record{Key: key, Value: v}
		return true
	}
	it.done = true
	return false
}

func (it *sliceIter) Record() memory.Record {
	return it.rec
}

func (it *sliceIter) Err() error { return it.err }
