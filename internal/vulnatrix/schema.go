package vulnatrix

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

const (
	// draft is the JSON Schema dialect of Vulnatrix's schemas.
	draft = "https://json-schema.org/draft/2020-12/schema"
	// maxSchemaCost bounds the size of the schema with every reference
	// written out, i.e. how often a single value of the dataset can be
	// checked. Without it a small schema whose definitions each use the next
	// one twice would take exponential time. The schema of v0.1.0 costs 344.
	maxSchemaCost = 5000
	// maxPattern bounds a regular expression of the schema. Go's expressions
	// run in linear time, so the length bounds the work.
	maxPattern = 500
	// schemaURL names the compiled schema; nothing is ever loaded from it.
	schemaURL = "urn:pentmax:vulnatrix"
)

// validateSchema validates the parsed dataset with the parsed schema of its
// release.
func validateSchema(schema, dataset any) error {
	unsupported := &FileError{File: SchemaFile, Reason: ReasonUnsupportedSchema}
	root, ok := schema.(map[string]any)
	if !ok || root["$schema"] != draft {
		return unsupported
	}
	// The schema's own name is not needed, and as the base of its references
	// it would only get in the way.
	doc := make(map[string]any, len(root))
	for k, v := range root {
		if k != "$id" {
			doc[k] = v
		}
	}
	c := schemaChecker{root: doc, costs: map[string]int{}}
	if _, err := c.cost(doc, 0); err != nil {
		return unsupported
	}
	comp := jsonschema.NewCompiler()
	comp.DefaultDraft(jsonschema.Draft2020)
	comp.AssertFormat()
	comp.UseLoader(noLoader{})
	if err := comp.AddResource(schemaURL, doc); err != nil {
		return unsupported
	}
	s, err := comp.Compile(schemaURL)
	if err != nil {
		return unsupported
	}
	if err := s.Validate(dataset); err != nil {
		var ve *jsonschema.ValidationError
		out := &FileError{File: DatasetFile, Reason: ReasonSchemaViolation}
		if errors.As(err, &ve) {
			out.Path = violationPath(ve)
		}
		return out
	}
	return nil
}

// violationPath names the deepest place of the first violation. Names from the
// dataset are part of it only when they are plain field names.
func violationPath(e *jsonschema.ValidationError) string {
	for len(e.Causes) > 0 {
		e = e.Causes[0]
	}
	var b strings.Builder
	for _, p := range e.InstanceLocation {
		if _, err := strconv.Atoi(p); err == nil && len(p) < 10 {
			b.WriteString("[" + p + "]")
			continue
		}
		if len(p) > 40 || strings.IndexFunc(p, notFieldRune) >= 0 {
			break
		}
		if b.Len() > 0 {
			b.WriteByte('.')
		}
		b.WriteString(p)
	}
	return b.String()
}

func notFieldRune(r rune) bool {
	return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z')
}

// schemaChecker refuses what Pentmax does not run in an uploaded schema.
type schemaChecker struct {
	root map[string]any
	// costs of the referenced definitions; visiting while one is computed.
	costs map[string]int
}

const (
	visiting       = -1
	maxSchemaDepth = 100
)

var errSchema = errors.New("unsupported schema")

// cost counts the values of v with every reference written out. It fails for
// references that leave the schema or form a cycle, for other ways to refer
// (anchors, dynamic references, nested identifiers), for long patterns, and
// above maxSchemaCost.
func (c *schemaChecker) cost(v any, depth int) (int, error) {
	if depth > maxSchemaDepth {
		return 0, errSchema
	}
	n := 1
	add := func(child any) error {
		m, err := c.cost(child, depth+1)
		n += m
		if err == nil && n > maxSchemaCost {
			err = errSchema
		}
		return err
	}
	switch v := v.(type) {
	case []any:
		for _, e := range v {
			if err := add(e); err != nil {
				return 0, err
			}
		}
	case map[string]any:
		for k, e := range v {
			s, isString := e.(string)
			switch k {
			case "$id", "$anchor", "$dynamicAnchor", "$dynamicRef", "$recursiveRef", "$recursiveAnchor", "$vocabulary", "id":
				if isString || k == "$vocabulary" {
					return 0, errSchema
				}
			case "pattern":
				if isString && len(s) > maxPattern {
					return 0, errSchema
				}
			case "patternProperties":
				m, ok := e.(map[string]any)
				for p := range m {
					ok = ok && len(p) <= maxPattern
				}
				if !ok {
					return 0, errSchema
				}
			case "$ref":
				if isString {
					m, err := c.refCost(s, depth)
					if err != nil {
						return 0, err
					}
					n += m
				}
			}
			// The definitions themselves cost nothing until they are used, but
			// they are checked.
			if k == "$defs" && depth == 0 {
				defs, ok := e.(map[string]any)
				if !ok {
					return 0, errSchema
				}
				for name := range defs {
					if _, err := c.refCost("#/$defs/"+name, depth); err != nil {
						return 0, err
					}
				}
				continue
			}
			if err := add(e); err != nil {
				return 0, err
			}
		}
	}
	if n > maxSchemaCost {
		return 0, errSchema
	}
	return n, nil
}

// refCost is the cost of a definition named by a reference. Only
// "#/$defs/name" is supported, the form Vulnatrix uses.
func (c *schemaChecker) refCost(ref string, depth int) (int, error) {
	name, ok := strings.CutPrefix(ref, "#/$defs/")
	if !ok || name == "" || strings.ContainsAny(name, "/~%") {
		return 0, errSchema
	}
	if n, ok := c.costs[name]; ok {
		if n == visiting {
			return 0, errSchema
		}
		return n, nil
	}
	defs, _ := c.root["$defs"].(map[string]any)
	def, ok := defs[name]
	if !ok {
		return 0, errSchema
	}
	c.costs[name] = visiting
	n, err := c.cost(def, depth+1)
	if err != nil {
		return 0, err
	}
	c.costs[name] = n
	return n, nil
}

type noLoader struct{}

func (noLoader) Load(url string) (any, error) {
	return nil, fmt.Errorf("loading %q is not allowed", url)
}
