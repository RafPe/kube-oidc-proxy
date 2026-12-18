// Copyright Jetstack Ltd. See LICENSE for details.
package kind

import "testing"

func TestImageTag(t *testing.T) {
	tests := []struct {
		image   string
		want    string
		wantErr bool
	}{
		{image: "kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5", want: "v1.37.0"},
		{image: "ghcr.io/rafpe/kind-node:v1.38.0-rc.1@sha256:fc4a3f62a2369f65a641cc490ef348b423723ca619170a9ad68028d47323c494", want: "v1.38.0-rc.1"},
		{image: "localhost:5000/kind-node:v1.38.0", want: "v1.38.0"},
		{image: "localhost:5000/kind-node@sha256:fc4a3f62a2369f65a641cc490ef348b423723ca619170a9ad68028d47323c494", wantErr: true},
		{image: "kindest/node", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.image, func(t *testing.T) {
			got, err := imageTag(tc.image)
			if (err != nil) != tc.wantErr {
				t.Fatalf("imageTag() err = %v, wantErr %v", err, tc.wantErr)
			}
			if got != tc.want {
				t.Fatalf("imageTag() = %q, want %q", got, tc.want)
			}
		})
	}
}
