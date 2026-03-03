# cljwt

Small JWT (JWS) signing + verification library for:

- Clojure (JVM)
- ClojureScript (browser, via WebCrypto)

Status: early (API may change until `1.0.0`).

## Install

`deps.edn`:

```clojure
{:deps {net.clojars.shaneharrigan/cljwt {:mvn/version "0.1.0"}}}
```

## Usage (JVM)

```clojure
(require '[cljwt.jwt :as jwt])
(require '[clojure.core.async :as async])

(def secret "super-secret")

(async/<!!
  (jwt/sign-async {:alg :HS256
                   :key secret
                   :claims {:sub "123" :admin true}}))
;; => {:ok "<token>"}

(let [{:keys [ok error]}
      (async/<!! (jwt/verify-async {:token "<token>"
                                   :alg :HS256
                                   :key secret
                                   :validate-claims? false}))]
  (when ok
    (:claims ok)))
```

## Usage (ClojureScript - browser)

WebCrypto is async, so the API is channel-based on both platforms:

```clojure
(ns my.app
  (:require [cljwt.jwt :as jwt]
            [clojure.core.async :as async]))

(async/go
  (let [{:keys [ok error]}
        (async/<! (jwt/sign-async {:alg :HS256
                                  :key "super-secret"
                                  :claims {:sub "123"}}))]
    (if ok
      (js/console.log ok)
      (js/console.error error))))
```

## Claim validation

`verify-async` can validate common registered claims:

- `exp` (expiry), `nbf` (not before), `iat` (issued at)
- optional `iss` and `aud` matching

## Development

Run tests:

```bash
clojure -M:test
```

Build jar:

```bash
clojure -T:build jar
```

Deploy to Clojars (token via env var only):

```bash
export CLOJARS_USERNAME="your-username"
printf "CLOJARS deploy token: " && read -s CLOJARS_PASSWORD && echo
export CLOJARS_PASSWORD

clojure -T:build deploy

unset CLOJARS_PASSWORD
```
