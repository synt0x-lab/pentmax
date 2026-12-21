package main

import (
	"fmt"
	"math"

	"github.com/synt0x-lab/pentmax/internal/auth"
	"github.com/synt0x-lab/pentmax/internal/config"
	"github.com/synt0x-lab/pentmax/internal/imaging"
	"github.com/synt0x-lab/pentmax/internal/toolimport"
)

// memoryBaseline is what pentmax uses besides the bounded peaks below:
// code, connection pools, caches and requests in flight.
const memoryBaseline = 64 << 20

// memoryBudget is the memory pentmax needs when its bounded peaks coincide:
// two password hashes, one image rendition (decoded image and
// encoded result), one report render and one tool import (what a
// file yields, one record and one token; the file itself is streamed). A
// render holds its bundle and what the renderer returns: the PDF, then
// with a DOCX the DOCX bundle and the DOCX, which together with
// the PDF stay within renderer.max_output_bytes, and finally the dated copy
// of the DOCX. Each peak has one slot, so the sum is the worst case; the
// render slot is shared by report renders and template previews
// (render.Slot), whose preview peak is at most a render's.
func memoryBudget(cfg config.Config) int64 {
	return memoryBaseline + auth.PeakHashBytes +
		imaging.DefaultLimits.MaxDecodeBytes + imaging.DefaultLimits.MaxOutputBytes +
		toolimport.PeakBytes +
		renderPeak(cfg.Renderer.MaxBundleBytes, cfg.Renderer.MaxOutputBytes)
}

// renderPeak is the most a report render holds: a bundle with the output
// (PDF and DOCX within one output limit), or after the DOCX bundle is
// dropped the output and a dated copy of the DOCX.
func renderPeak(bundle, output int64) int64 { return max(bundle, output) + output }

// checkMemoryBudget refuses a configuration whose worst case exceeds the
// Go memory limit (GOMEMLIMIT; limit is debug.SetMemoryLimit(-1)). The
// limit sits below the container's, so the budget fitting under it keeps
// the container from being killed. Without a limit nothing is checked
// (development and tests).
func checkMemoryBudget(limit int64, cfg config.Config) error {
	if limit == math.MaxInt64 {
		return nil
	}
	if need := memoryBudget(cfg); need > limit {
		return fmt.Errorf("the worst-case memory use is %d MiB (the larger of renderer.max_bundle_bytes and renderer.max_output_bytes, plus renderer.max_output_bytes "+
			"+ %d MiB for password hashing, image renditions, tool imports and the baseline) but GOMEMLIMIT is %d MiB: "+
			"raise GOMEMLIMIT and the container's memory limit together, or lower the renderer limits",
			need>>20, (need-renderPeak(cfg.Renderer.MaxBundleBytes, cfg.Renderer.MaxOutputBytes))>>20, limit>>20)
	}
	return nil
}
