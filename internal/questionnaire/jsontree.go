package questionnaire

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// node is a parsed JSON value that keeps the order of object keys (the
// order of the questions) and refuses duplicate keys, which encoding/json
// and the schema validator would silently resolve to the last one.
type node struct {
	kind nodeKind
	keys []string         // object: keys in document order
	obj  map[string]*node // object
	arr  []*node          // array
	str  string           // string
	num  json.Number      // number
	b    bool             // bool
}

type nodeKind int

const (
	kindNull nodeKind = iota
	kindObject
	kindArray
	kindString
	kindNumber
	kindBool
)

func (k nodeKind) String() string {
	return [...]string{"null", "object", "array", "string", "number", "boolean"}[k]
}

// maxDepth bounds nesting; templates need four levels.
const maxDepth = 16

var (
	errDuplicateKey = errors.New("duplicate key")
	errTooDeep      = errors.New("nested too deeply")
)

// parseTree parses one JSON value with nothing after it.
func parseTree(data []byte) (*node, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	n, err := readNode(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("data after the value")
	}
	return n, nil
}

func readNode(dec *json.Decoder, depth int) (*node, error) {
	if depth > maxDepth {
		return nil, errTooDeep
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			n := &node{kind: kindObject, obj: map[string]*node{}}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key, ok := kt.(string)
				if !ok {
					return nil, errors.New("object key is not a string")
				}
				if _, dup := n.obj[key]; dup {
					return nil, fmt.Errorf("%w %q", errDuplicateKey, key)
				}
				v, err := readNode(dec, depth+1)
				if err != nil {
					return nil, err
				}
				n.keys = append(n.keys, key)
				n.obj[key] = v
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return n, nil
		case '[':
			n := &node{kind: kindArray}
			for dec.More() {
				v, err := readNode(dec, depth+1)
				if err != nil {
					return nil, err
				}
				n.arr = append(n.arr, v)
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return n, nil
		default:
			return nil, fmt.Errorf("unexpected %q", t)
		}
	case string:
		return &node{kind: kindString, str: t}, nil
	case json.Number:
		return &node{kind: kindNumber, num: t}, nil
	case bool:
		return &node{kind: kindBool, b: t}, nil
	case nil:
		return &node{kind: kindNull}, nil
	default:
		return nil, fmt.Errorf("unexpected token %v", tok)
	}
}

// value converts the tree into the generic form the schema validator takes
// (maps, slices, json.Number).
func (n *node) value() any {
	switch n.kind {
	case kindObject:
		m := make(map[string]any, len(n.obj))
		for k, v := range n.obj {
			m[k] = v.value()
		}
		return m
	case kindArray:
		a := make([]any, 0, len(n.arr))
		for _, v := range n.arr {
			a = append(a, v.value())
		}
		return a
	case kindString:
		return n.str
	case kindNumber:
		return n.num
	case kindBool:
		return n.b
	default:
		return nil
	}
}
