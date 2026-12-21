package buildinfo

import (
	"runtime"
	"runtime/debug"
	"testing"
)

func TestFromBuildInfo(t *testing.T) {
	t.Parallel()

	const rev = "0123456789abcdef0123456789abcdef01234567"

	tests := []struct {
		name        string
		linkVersion string
		bi          *debug.BuildInfo
		want        Info
	}{
		{
			name: "no build info falls back to dev and runtime version",
			want: Info{Version: DevVersion, GoVersion: runtime.Version()},
		},
		{
			name: "devel module version is ignored",
			bi: &debug.BuildInfo{
				GoVersion: "go1.27.3",
				Main:      debug.Module{Version: "(devel)"},
			},
			want: Info{Version: DevVersion, GoVersion: "go1.27.3"},
		},
		{
			name: "module version and vcs settings are used",
			bi: &debug.BuildInfo{
				GoVersion: "go1.27.3",
				Main:      debug.Module{Version: "v0.1.0"},
				Settings: []debug.BuildSetting{
					{Key: "vcs.revision", Value: rev},
					{Key: "vcs.modified", Value: "true"},
				},
			},
			want: Info{Version: "v0.1.0", Revision: rev, Modified: true, GoVersion: "go1.27.3"},
		},
		{
			name:        "link-time version wins over module version",
			linkVersion: " v1.2.3 ",
			bi: &debug.BuildInfo{
				GoVersion: "go1.27.3",
				Main:      debug.Module{Version: "v0.1.0"},
				Settings:  []debug.BuildSetting{{Key: "vcs.modified", Value: "false"}},
			},
			want: Info{Version: "v1.2.3", GoVersion: "go1.27.3"},
		},
		{
			name:        "blank link-time version is ignored",
			linkVersion: "   ",
			want:        Info{Version: DevVersion, GoVersion: runtime.Version()},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := fromBuildInfo(tt.linkVersion, tt.bi); got != tt.want {
				t.Errorf("fromBuildInfo() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestInfoString(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		info Info
		want string
	}{
		{
			name: "minimal",
			info: Info{Version: DevVersion, GoVersion: "go1.27.3"},
			want: "dev (go1.27.3)",
		},
		{
			name: "long revision is shortened",
			info: Info{
				Version:   "v1.2.3",
				Revision:  "0123456789abcdef0123456789abcdef01234567",
				Modified:  true,
				GoVersion: "go1.27.3",
			},
			want: "v1.2.3 (rev 0123456789ab, modified, go1.27.3)",
		},
		{
			name: "short revision is kept",
			info: Info{Version: "v1.2.3", Revision: "abc", GoVersion: "go1.27.3"},
			want: "v1.2.3 (rev abc, go1.27.3)",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.info.String(); got != tt.want {
				t.Errorf("String() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestGet(t *testing.T) {
	t.Parallel()

	got := Get()
	if got.Version == "" {
		t.Error("Get().Version is empty")
	}
	if got.GoVersion == "" {
		t.Error("Get().GoVersion is empty")
	}
}
