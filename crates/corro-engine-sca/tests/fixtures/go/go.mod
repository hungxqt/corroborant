module example.com/shop

go 1.22

toolchain go1.22.4

require (
	github.com/google/uuid v1.6.0
	github.com/pkg/errors v0.9.1
	golang.org/x/text v0.16.0
	gopkg.in/yaml.v3 v3.0.1 // indirect
)

require github.com/upstream/lib v1.4.0

// The fork carries a fix that upstream has not released yet.
replace github.com/upstream/lib => github.com/acme/fork v1.4.2

replace github.com/pkg/errors v0.9.1 => ./third_party/errors

exclude golang.org/x/text v0.15.0
