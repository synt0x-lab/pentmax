package docx

import "time"

// SetDates is Finish without EndWithParagraph: only the dates change.
func SetDates(b []byte, t time.Time) ([]byte, error) {
	return rewrite(b, map[string]func([]byte) ([]byte, error){corePart: dates(t)})
}
