module cloudeng.io/webapp/cmd/acme

go 1.27.0

require (
	cloudeng.io/aws v0.0.0-20261113223917-0169958b35e4
	cloudeng.io/cmdutil v0.0.0-20261210230930-795a3232599c
	cloudeng.io/errors v0.0.14-0.20260312171538-61fcde6ce278
	cloudeng.io/file v0.0.0-20261210230930-795a3232599c
	cloudeng.io/logging v0.0.0-20261207162947-d9f98b2bf7c9
	cloudeng.io/net v0.0.0-20261210230930-795a3232599c
	cloudeng.io/webapp v0.0.0-20251211202122-3206a59d8279
	golang.org/x/crypto v0.61.0
)

require (
	cloudeng.io/algo v0.0.0-20261210203704-21556aa4465e // indirect
	cloudeng.io/os v0.0.0-20261209042949-c0f7249fdd54 // indirect
	cloudeng.io/sync v0.0.13-0.20261210230930-795a3232599c // indirect
	cloudeng.io/sys v0.0.0-20261210203704-21556aa4465e // indirect
	cloudeng.io/text v0.0.16-0.20260624171915-da98fe9dec2b // indirect
	cloudeng.io/types v0.0.0-20261210203704-21556aa4465e // indirect
	github.com/aws/aws-sdk-go-v2 v1.48.0 // indirect
	github.com/aws/aws-sdk-go-v2/config v1.33.21 // indirect
	github.com/aws/aws-sdk-go-v2/credentials v1.21.3 // indirect
	github.com/aws/aws-sdk-go-v2/feature/ec2/imds v1.20.9 // indirect
	github.com/aws/aws-sdk-go-v2/internal/configsources v1.5.12 // indirect
	github.com/aws/aws-sdk-go-v2/internal/endpoints/v2 v2.8.12 // indirect
	github.com/aws/aws-sdk-go-v2/internal/v4a v1.5.12 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/accept-encoding v1.13.25 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/presigned-url v1.14.12 // indirect
	github.com/aws/aws-sdk-go-v2/service/secretsmanager v1.51.0 // indirect
	github.com/aws/aws-sdk-go-v2/service/signin v1.14.0 // indirect
	github.com/aws/aws-sdk-go-v2/service/sso v1.39.5 // indirect
	github.com/aws/aws-sdk-go-v2/service/ssooidc v1.44.5 // indirect
	github.com/aws/aws-sdk-go-v2/service/sts v1.53.0 // indirect
	github.com/aws/smithy-go v1.28.10 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	gopkg.in/yaml.v3 v3.0.1 // indirect
)

replace cloudeng.io/webapp => ../..
