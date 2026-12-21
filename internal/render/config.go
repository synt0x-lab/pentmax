package render

import "github.com/synt0x-lab/pentmax/internal/config"

// NewClientFromConfig returns the client of the renderer configuration,
// or nil when no renderer is configured (renderer.url empty). This is the
// one place where pentmax reveals the renderer token: it goes into the
// Authorization header of requests to the renderer only.
func NewClientFromConfig(r config.Renderer) (*Client, error) {
	if r.URL == "" {
		return nil, nil //nolint:nilnil // no renderer configured is not an error
	}
	return NewClient(ClientOptions{
		URL: r.URL, Token: r.Token.Reveal(), Timeout: r.Timeout,
		MaxBundleBytes: r.MaxBundleBytes, MaxOutputBytes: r.MaxOutputBytes,
	})
}
