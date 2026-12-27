package detect

import "container/list"

// lru is a map that forgets its least recently used entry when full, so a flood
// of new keys cannot grow memory.
type lru[V any] struct {
	max   int
	order *list.List
	items map[string]*list.Element
}

type lruItem[V any] struct {
	key   string
	value V
}

func newLRU[V any](maximum int) *lru[V] {
	return &lru[V]{max: maximum, order: list.New(), items: map[string]*list.Element{}}
}

func (l *lru[V]) get(key string) (V, bool) {
	if e := l.items[key]; e != nil {
		l.order.MoveToFront(e)
		return e.Value.(*lruItem[V]).value, true
	}
	var zero V
	return zero, false
}

func (l *lru[V]) put(key string, v V) {
	if e := l.items[key]; e != nil {
		e.Value.(*lruItem[V]).value = v
		l.order.MoveToFront(e)
		return
	}
	l.items[key] = l.order.PushFront(&lruItem[V]{key, v})
	if l.order.Len() > l.max {
		last := l.order.Back()
		l.order.Remove(last)
		delete(l.items, last.Value.(*lruItem[V]).key)
	}
}

func (l *lru[V]) delete(key string) {
	if e := l.items[key]; e != nil {
		l.order.Remove(e)
		delete(l.items, key)
	}
}

func (l *lru[V]) len() int { return l.order.Len() }
