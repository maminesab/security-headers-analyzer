# Checks

SHA has 41 checks. The severity is the default: the context of a site and custom profiles can change it.
Run `security-headers-analyzer explain ID` for the reason, impact, fix and references of a check.

## Transport

| ID | Severity | What it means when it fails |
|---|---|---|
| `HSTS_INVALID` | medium | Strict-Transport-Security header is malformed |
| `HSTS_MISSING` | medium | Strict-Transport-Security header is missing |
| `HTTP_NOT_REDIRECTED_TO_HTTPS` | medium | Plain-HTTP endpoint does not redirect to HTTPS |
| `HTTP_REDIRECT_INSECURE_TARGET` | medium | HTTP redirect points to another HTTP URL |
| `HSTS_MAX_AGE_LOW` | low | HSTS max-age is short |
| `HSTS_PRELOAD_INVALID` | low | HSTS preload directive without preload requirements |
| `HSTS_NO_INCLUDE_SUBDOMAINS` | info | HSTS does not cover subdomains |
| `HTTP_REDIRECT_TEMPORARY` | info | HTTP to HTTPS redirect is temporary |

## Content-Security-Policy

| ID | Severity | What it means when it fails |
|---|---|---|
| `CSP_NONCE_REUSE` | high | CSP nonce is identical across responses |
| `CSP_UNSAFE_INLINE` | high | CSP allows inline scripts ('unsafe-inline') |
| `CSP_WILDCARD_SOURCE` | high | CSP script sources are too broad |
| `CSP_MISSING` | medium | No enforced Content-Security-Policy |
| `CSP_MISSING_OBJECT_SRC` | medium | CSP does not restrict object-src |
| `CSP_UNSAFE_EVAL` | medium | CSP allows 'unsafe-eval' |
| `CSP_INSECURE_SCHEME` | low | CSP allows plain-HTTP sources |
| `CSP_MISSING_BASE_URI` | low | CSP does not restrict base-uri |
| `CSP_UNSAFE_INLINE_STYLE` | low | CSP allows inline styles ('unsafe-inline') |
| `CSP_UNKNOWN_DIRECTIVE` | info | CSP contains an unrecognised directive |

## Cookies

| ID | Severity | What it means when it fails |
|---|---|---|
| `COOKIE_MISSING_HTTPONLY` | medium | Cookie is missing the HttpOnly attribute |
| `COOKIE_MISSING_SECURE` | medium | Cookie is missing the Secure attribute |
| `COOKIE_SAMESITE_NONE_INSECURE` | medium | SameSite=None cookie without Secure |
| `COOKIE_PREFIX_VIOLATION` | low | Cookie prefix requirements are not met |
| `COOKIE_SAMESITE_MISSING` | info | Cookie has no SameSite attribute |

## Framing

| ID | Severity | What it means when it fails |
|---|---|---|
| `FRAME_PROTECTION_MISSING` | medium | No clickjacking protection (X-Frame-Options or CSP frame-ancestors) |
| `XFO_INVALID` | low | X-Frame-Options has an unsupported value |

## Content types

| ID | Severity | What it means when it fails |
|---|---|---|
| `XCTO_INVALID` | low | X-Content-Type-Options has an unexpected value |
| `XCTO_MISSING` | low | X-Content-Type-Options header is missing |

## Privacy

| ID | Severity | What it means when it fails |
|---|---|---|
| `REFERRER_POLICY_INVALID` | low | Referrer-Policy contains no recognised value |
| `REFERRER_POLICY_UNSAFE` | low | Referrer-Policy can leak full URLs |
| `REFERRER_POLICY_MISSING` | info | Referrer-Policy header is not set |

## Browser features

| ID | Severity | What it means when it fails |
|---|---|---|
| `PERMISSIONS_POLICY_BROAD` | low | Permissions-Policy allows a sensitive feature for every origin |
| `PERMISSIONS_POLICY_INVALID` | low | Permissions-Policy appears malformed |
| `PERMISSIONS_POLICY_MISSING` | info | Permissions-Policy header is not set |

## Cross-origin isolation

| ID | Severity | What it means when it fails |
|---|---|---|
| `COEP_INVALID` | low | Cross-Origin-Embedder-Policy has an unrecognised value |
| `COOP_INVALID` | low | Cross-Origin-Opener-Policy has an unrecognised value |
| `CORP_INVALID` | low | Cross-Origin-Resource-Policy has an unrecognised value |

## Disclosure

| ID | Severity | What it means when it fails |
|---|---|---|
| `INFO_DISCLOSURE` | low | Response discloses server or framework details |

## Obsolete headers

| ID | Severity | What it means when it fails |
|---|---|---|
| `LEGACY_PUBLIC_KEY_PINS` | low | Deprecated Public-Key-Pins header is sent |
| `LEGACY_XSS_PROTECTION` | low | Legacy X-XSS-Protection filter is enabled |
| `LEGACY_EXPECT_CT` | info | Obsolete Expect-CT header is sent |

## Consistency across pages

| ID | Severity | What it means when it fails |
|---|---|---|
| `ROUTE_HEADER_INCONSISTENT` | medium | Security header present on some routes but missing on others |
