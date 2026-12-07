# Package [cloudeng.io/webapp/cookies](https://pkg.go.dev/cloudeng.io/webapp/cookies?tab=doc)

```go
import cloudeng.io/webapp/cookies
```


## Constants
### MaxCookieSize, DefaultCookieSizeMargin, MaxSafeCookieSize
```go
const (
	// MaxCookieSize is the 4 KiB per-cookie size that RFC 6265 (section 6.1)
	// requires browsers to support, measured over the cookie's name, value and
	// attributes. Some browsers apply their limit to the name and value only,
	// so checking the whole serialized cookie against it is deliberately
	// conservative.
	MaxCookieSize = 4096
	// DefaultCookieSizeMargin is the safety margin subtracted from MaxCookieSize
	// to avoid browsers silently ignoring cookies near the 4 KiB limit.
	DefaultCookieSizeMargin = 256
	// MaxSafeCookieSize is the maximum serialized cookie size allowed by
	// CheckSize (MaxCookieSize - DefaultCookieSizeMargin).
	MaxSafeCookieSize = MaxCookieSize - DefaultCookieSizeMargin
)
```



## Variables
### ErrCookieTooLarge
```go
ErrCookieTooLarge = errors.New("cookie size exceeds limit")

```
ErrCookieTooLarge is returned when a serialized cookie exceeds the allowed
maximum size.



## Functions
### Func CheckSize
```go
func CheckSize(ck *http.Cookie) error
```
CheckSize returns ErrCookieTooLarge if the serialized form of ck (as written
in a Set-Cookie header) exceeds MaxSafeCookieSize (4096 - 256 bytes).
It also returns an error if ck is nil or has an invalid or empty name.

### Func CheckSizeWithMargin
```go
func CheckSizeWithMargin(ck *http.Cookie, margin int) error
```
CheckSizeWithMargin returns ErrCookieTooLarge if the serialized form of ck
exceeds MaxCookieSize - margin. It returns an error if ck is nil, has an
invalid or empty name, or if margin is negative or >= MaxCookieSize.



## Types
### Type ScopeAndDuration
```go
type ScopeAndDuration struct {
	Domain   string        `yaml:"domain" doc:"cookie domain"`
	Path     string        `yaml:"path" doc:"cookie path"`
	Duration time.Duration `yaml:"duration" doc:"cookie duration"`
}
```
ScopeAndDuration represents the scope and duration settings for cookies.

### Methods

```go
func (d ScopeAndDuration) Cookie(value string) *http.Cookie
```
Cookie returns a new http.Cookie with the specified value and the scope and
duration settings from the ScopeAndDuration receiver. Secure and HttpOnly
are set to true, and SameSite is set to Strict mode.


```go
func (d ScopeAndDuration) SetDefaults(domain, path string, duration time.Duration) ScopeAndDuration
```
SetDefaults uses the supplied values as defaults for ScopeAndDuration if the
current values are not already set.




### Type Secure
```go
type Secure string
```
Secure represents a named cookie that is set 'securely'. It is primarily
intended to document and track the use of cookies in a web application.

### Methods

```go
func (c Secure) Read(r *http.Request) (string, bool)
```
Read reads the cookie from the request and returns its value. If the cookie
is not present, it returns an empty string and false.


```go
func (c Secure) ReadAndClear(rw http.ResponseWriter, r *http.Request) (string, bool)
```
ReadAndClear reads a cookie and requests its removal by setting its MaxAge
to -1 and its value to an empty string.


```go
func (c Secure) Set(rw http.ResponseWriter, ck *http.Cookie)
```
Set sets the supplied cookie securely with the name of the cookie specified
in the receiver and secure values for HttpOnly, Secure and SameSite (true,
true, SameSiteStrictMode). All other fields in ck are used as specified.


```go
func (c Secure) SetChecked(rw http.ResponseWriter, ck *http.Cookie) error
```
SetChecked sets the supplied cookie securely like Set after verifying its
serialized size via CheckSize. If CheckSize returns an error, the cookie is
not written to rw, but ck's Name, HttpOnly, Secure and SameSite fields have
still been overwritten.




### Type T
```go
type T string
```
T represents a named cookie. It is primarily intended to document and track
the use of cookies in a web application.

### Methods

```go
func (c T) Read(r *http.Request) (string, bool)
```
Read reads the cookie from the request and returns its value. If the cookie
is not present, it returns an empty string and false.


```go
func (c T) ReadAndClear(rw http.ResponseWriter, r *http.Request) (string, bool)
```
ReadAndClear reads a cookie and requests its removal by setting its MaxAge
to -1 and its value to an empty string.


```go
func (c T) Set(rw http.ResponseWriter, ck *http.Cookie)
```
Set sets the supplied cookie with the name of the cookie specified in the
receiver. It overwrites the Name in ck. All other fields in ck are used as
specified.


```go
func (c T) SetChecked(rw http.ResponseWriter, ck *http.Cookie) error
```
SetChecked sets the supplied cookie like Set after verifying its serialized
size via CheckSize. If CheckSize returns an error, the cookie is not written
to rw, but ck's Name has still been overwritten.







