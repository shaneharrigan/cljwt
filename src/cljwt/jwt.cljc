(ns cljwt.jwt
  (:require [clojure.core.async :as async]
            [clojure.data.json :as json]
            [clojure.string :as str])
  #?(:clj (:import (java.nio.charset StandardCharsets)
                   (java.security MessageDigest KeyFactory KeyPairGenerator SecureRandom Signature)
                   (java.security.spec PKCS8EncodedKeySpec X509EncodedKeySpec)
                   (javax.crypto Mac)
                   (javax.crypto.spec SecretKeySpec)
                   (java.util Base64))))

(defn- ex
  ([type message] (ex-info message {:type type}))
  ([type message data] (ex-info message (assoc data :type type))))

(defn- now-seconds []
  #?(:clj (quot (System/currentTimeMillis) 1000)
     :cljs (quot (.now js/Date) 1000)))

(defn- json-encode [m]
  #?(:clj (json/write-str m)
     :cljs (.stringify js/JSON (clj->js m))))

(defn- json-decode [s]
  #?(:clj (json/read-str s :key-fn keyword)
     :cljs (js->clj (.parse js/JSON s) :keywordize-keys true)))

(defn- utf8-bytes [s]
  #?(:clj (.getBytes (str s) StandardCharsets/UTF_8)
     :cljs (let [enc (js/TextEncoder.)]
             (.encode enc (str s)))))

(defn- utf8-string [bytes]
  #?(:clj (String. ^bytes bytes StandardCharsets/UTF_8)
     :cljs (let [dec (js/TextDecoder. "utf-8")]
             (.decode dec bytes))))

(defn- b64url-encode-bytes [bytes]
  #?(:clj (let [enc (.. Base64 getUrlEncoder withoutPadding)]
            (.encodeToString enc ^bytes bytes))
     :cljs (let [bin (js/Uint8Array. bytes)
                 len (.-length bin)
                 ;; btoa expects binary string
                 s (let [arr (array)]
                     (dotimes [i len]
                       (.push arr (js/String.fromCharCode (aget bin i))))
                     (.join arr ""))
                 b64 (js/btoa s)]
             (-> b64
                 (str/replace #"\+" "-")
                 (str/replace #"/" "_")
                 (str/replace #"=+$" "")))))

(defn- b64url-decode-bytes [s]
  (let [s (-> (str s)
              (str/replace #"-" "+")
              (str/replace #"_" "/"))
        pad (mod (- 4 (mod (count s) 4)) 4)
        s (str s (apply str (repeat pad "=")))]
    #?(:clj (let [dec (Base64/getDecoder)]
              (.decode dec ^String s))
       :cljs (let [raw (js/atob s)
                   out (js/Uint8Array. (.-length raw))]
               (dotimes [i (.-length raw)]
                 (aset out i (.charCodeAt raw i)))
               out))))

(defn- constant-time-bytes=? [a b]
  #?(:clj (MessageDigest/isEqual ^bytes a ^bytes b)
     :cljs (let [a (js/Uint8Array. a)
                 b (js/Uint8Array. b)
                 al (.-length a)
                 bl (.-length b)]
             (when (not= al bl) false)
             (loop [i 0
                    diff 0]
               (if (< i al)
                 (recur (inc i) (bit-or diff (bit-xor (aget a i) (aget b i))))
                 (zero? diff))))))

(defn decode
  "Parses a compact JWS string without verifying.

  Returns {:header map :claims map :signature-bytes bytes :signing-input string}.
  Throws ex-info on malformed input." 
  [token]
  (let [parts (str/split (str token) #"\." -1)]
    (when (not= 3 (count parts))
      (throw (ex :jwt/malformed "JWT must have 3 dot-separated parts" {:parts (count parts)})))
    (let [[h p s] parts
          header (-> h b64url-decode-bytes utf8-string json-decode)
          claims (-> p b64url-decode-bytes utf8-string json-decode)
          sig-bytes (b64url-decode-bytes s)
          signing-input (str h "." p)]
      {:header header
       :claims claims
       :signature-bytes sig-bytes
       :signing-input signing-input})))

(defn- jws-header [alg header]
  (merge {:typ "JWT"
          :alg (name alg)}
         header))

(defn- signing-input [header claims]
  (let [h (-> header json-encode utf8-bytes b64url-encode-bytes)
        p (-> claims json-encode utf8-bytes b64url-encode-bytes)]
    {:h h :p p :input (str h "." p)}))

(defn- ensure-alg-allowed! [header {:keys [alg algs] :as opts}]
  (let [header-alg (some-> (:alg header) str)
        allowed (cond
                  alg #{(name alg)}
                  (seq algs) (set (map name algs))
                  :else nil)]
    (when (or (nil? header-alg) (str/blank? header-alg))
      (throw (ex :jwt/malformed "Missing alg in header" {:header header})))
    (when (= "none" (str/lower-case header-alg))
      (throw (ex :jwt/unsupported "alg=none is not allowed" {:alg header-alg})))
    (when (and allowed (not (contains? allowed header-alg)))
      (throw (ex :jwt/unsupported "JWT alg not in allowed set" {:alg header-alg :allowed allowed})))
    header-alg))

;; --- JVM crypto ---

#?(:clj
   (defn- mac-alg [alg]
     (case alg
       :HS256 "HmacSHA256"
       :HS384 "HmacSHA384"
       :HS512 "HmacSHA512"
       (throw (ex :jwt/unsupported "Unsupported HMAC alg" {:alg alg}))))
  )

#?(:clj
   (defn- hmac-sign-bytes [alg key-bytes signing-input-str]
     (let [mac (Mac/getInstance (mac-alg alg))
           sk (SecretKeySpec. ^bytes key-bytes (mac-alg alg))]
       (.init mac sk)
       (.doFinal mac ^bytes (utf8-bytes signing-input-str)))))

#?(:clj
   (defn- rsa-sig-alg [alg]
     (case alg
       :RS256 "SHA256withRSA"
       (throw (ex :jwt/unsupported "Unsupported RSA alg" {:alg alg}))))
   )

#?(:clj
   (defn- ec-sig-alg [alg]
     (case alg
       :ES256 "SHA256withECDSA"
       (throw (ex :jwt/unsupported "Unsupported EC alg" {:alg alg}))))
   )

#?(:clj
   (defn- biginteger->fixed-bytes [^java.math.BigInteger n size]
     (let [ba (.toByteArray n)
           ba (if (and (> (alength ba) size) (zero? (aget ba 0)))
                (java.util.Arrays/copyOfRange ba 1 (alength ba))
                ba)]
       (when (> (alength ba) size)
         (throw (ex :jwt/malformed "Integer too large for curve" {:size size})))
       (let [out (byte-array size)
             offset (- size (alength ba))]
         (System/arraycopy ba 0 out offset (alength ba))
         out))))

#?(:clj
   (defn- der->jws-ecdsa
     "Convert DER-encoded ECDSA signature into JWS raw (R||S). ES256 only." 
     [^bytes der]
     ;; Minimal ASN.1 parser for: 30 len 02 rlen r 02 slen s
     (let [b (java.io.ByteArrayInputStream. der)
           read1 (fn [] (.read b))
           tag (read1)]
       (when (not= 0x30 tag)
         (throw (ex :jwt/malformed "Bad ECDSA DER signature" {})))
       (let [_len (read1)
             int-tag1 (read1)]
         (when (not= 0x02 int-tag1)
           (throw (ex :jwt/malformed "Bad ECDSA DER signature" {})))
         (let [rlen (read1)
               rbytes (.readNBytes b rlen)
               int-tag2 (read1)]
           (when (not= 0x02 int-tag2)
             (throw (ex :jwt/malformed "Bad ECDSA DER signature" {})))
           (let [slen (read1)
                 sbytes (.readNBytes b slen)
                 r (java.math.BigInteger. 1 rbytes)
                 s (java.math.BigInteger. 1 sbytes)
                 rfixed (biginteger->fixed-bytes r 32)
                 sfixed (biginteger->fixed-bytes s 32)
                 out (byte-array 64)]
             (System/arraycopy rfixed 0 out 0 32)
             (System/arraycopy sfixed 0 out 32 32)
             out)))))
      )

#?(:clj
   (defn- jws-ecdsa->der
     "Convert JWS raw (R||S) signature into DER-encoded form. ES256 only." 
     [sig-bytes]
     (let [sig ^bytes sig-bytes]
       (when (not= 64 (alength sig))
         (throw (ex :jwt/malformed "Bad ES256 signature length" {:len (alength sig)})))
       (let [r (java.math.BigInteger. 1 (java.util.Arrays/copyOfRange sig 0 32))
             s (java.math.BigInteger. 1 (java.util.Arrays/copyOfRange sig 32 64))
             rba (.toByteArray r)
             sba (.toByteArray s)
             ensure-pos
             (fn [^bytes ba]
               (if (and (pos? (alength ba)) (neg? (aget ba 0)))
                 (let [out (byte-array (inc (alength ba)))]
                   (aset out 0 (byte 0))
                   (System/arraycopy ba 0 out 1 (alength ba))
                   out)
                 ba))
             rba (ensure-pos rba)
             sba (ensure-pos sba)
             total (+ 2 (alength rba) 2 (alength sba))
             out (java.io.ByteArrayOutputStream.)]
         (.write out 0x30)
         (.write out total)
         (.write out 0x02)
         (.write out (alength rba))
         (.write out rba)
         (.write out 0x02)
         (.write out (alength sba))
         (.write out sba)
         (.toByteArray out)))))

#?(:clj
   (defn pem->bytes
     "Extracts and base64-decodes the body of a PEM string." 
     [pem]
     (let [lines (->> (str/split-lines (str pem))
                      (remove #(or (str/starts-with? % "-----BEGIN")
                                   (str/starts-with? % "-----END")
                                   (str/blank? %))))
           b64 (apply str lines)
               dec (Base64/getDecoder)]
       (.decode dec ^String b64))))

#?(:clj
   (defn pkcs8-private-key
     "Creates a JVM PrivateKey from PKCS#8 PEM bytes for RSA or EC.

  alg: :RSA or :EC" 
     [alg pem]
     (let [bytes (if (string? pem) (pem->bytes pem) pem)
           spec (PKCS8EncodedKeySpec. ^bytes bytes)
           kf (KeyFactory/getInstance (case alg :RSA "RSA" :EC "EC"))]
       (.generatePrivate kf spec))))

#?(:clj
   (defn spki-public-key
     "Creates a JVM PublicKey from X.509 SPKI PEM bytes for RSA or EC.

  alg: :RSA or :EC" 
     [alg pem]
     (let [bytes (if (string? pem) (pem->bytes pem) pem)
           spec (X509EncodedKeySpec. ^bytes bytes)
           kf (KeyFactory/getInstance (case alg :RSA "RSA" :EC "EC"))]
       (.generatePublic kf spec))))

#?(:clj
   (defn- rsa-sign-bytes [alg private-key signing-input-str]
     (let [sig (Signature/getInstance (rsa-sig-alg alg))]
       (.initSign sig private-key)
       (.update sig (utf8-bytes signing-input-str))
       (.sign sig)))
   )

#?(:clj
   (defn- rsa-verify? [alg public-key signing-input-str signature-bytes]
     (let [sig (Signature/getInstance (rsa-sig-alg alg))]
       (.initVerify sig public-key)
       (.update sig (utf8-bytes signing-input-str))
       (.verify sig ^bytes signature-bytes))))

#?(:clj
   (defn- ec-sign-bytes [alg private-key signing-input-str]
     (let [sig (Signature/getInstance (ec-sig-alg alg))]
       (.initSign sig private-key)
       (.update sig (utf8-bytes signing-input-str))
       (-> (.sign sig) der->jws-ecdsa)))
   )

#?(:clj
   (defn- ec-verify? [alg public-key signing-input-str signature-bytes]
     (let [sig (Signature/getInstance (ec-sig-alg alg))]
       (.initVerify sig public-key)
       (.update sig (utf8-bytes signing-input-str))
       (.verify sig (jws-ecdsa->der signature-bytes)))))

;; --- CLJS crypto (WebCrypto) ---

#?(:cljs
   (defn- subtle []
     (some-> js/crypto .-subtle)))

#?(:cljs
   (defn- ensure-subtle! []
     (when-not (subtle)
       (throw (ex :jwt/unsupported "WebCrypto (crypto.subtle) not available" {})))))

#?(:cljs
   (defn pem->bytes
     "Extracts and base64-decodes the body of a PEM string." 
     [pem]
     (let [lines (->> (str/split-lines (str pem))
                      (remove #(or (str/starts-with? % "-----BEGIN")
                                   (str/starts-with? % "-----END")
                                   (str/blank? %))))
           b64 (apply str lines)
           raw (js/atob b64)
           out (js/Uint8Array. (.-length raw))]
       (dotimes [i (.-length raw)]
         (aset out i (.charCodeAt raw i)))
       out)))

#?(:cljs
   (defn import-key-async
     "Imports a key for WebCrypto.

  opts:
  - {:kty :oct :key "secret" :alg :HS256} -> imports an HMAC key
  - {:kty :RSA :public-pem "..." :alg :RS256} -> imports RSA public key from SPKI
  - {:kty :RSA :private-pem "..." :alg :RS256} -> imports RSA private key from PKCS8
  - {:kty :EC :public-pem "..." :alg :ES256} -> imports EC public key from SPKI
  - {:kty :EC :private-pem "..." :alg :ES256} -> imports EC private key from PKCS8
  - {:kty :RSA/:EC :jwk {...} :usage :public/:private} -> imports JWK

  Returns a channel that yields {:ok CryptoKey} or {:error ex}." 
     [{:keys [kty key alg public-pem private-pem jwk usage] :as opts}]
     (async/go
       (try
         (ensure-subtle!)
         (let [sub (subtle)
               alg-name (name alg)
               result
               (cond
                 (= kty :oct)
                 (let [hash (case alg
                              :HS256 "SHA-256"
                              :HS384 "SHA-384"
                              :HS512 "SHA-512"
                              (throw (ex :jwt/unsupported "Unsupported HMAC alg" {:alg alg})))
                       raw (utf8-bytes key)
                       params #js {:name "HMAC" :hash #js {:name hash}}]
                   (<! (js->clj (.importKey sub "raw" raw params false #js ["sign" "verify"]) :keywordize-keys true)))

                 jwk
                 (let [jwk-js (clj->js jwk)
                       params (case alg
                                :RS256 #js {:name "RSASSA-PKCS1-v1_5" :hash #js {:name "SHA-256"}}
                                :ES256 #js {:name "ECDSA" :namedCurve "P-256"}
                                (throw (ex :jwt/unsupported "Unsupported alg" {:alg alg})))
                       usages (case usage
                                :public #js ["verify"]
                                :private #js ["sign"]
                                #js ["sign" "verify"])]
                   (.importKey sub "jwk" jwk-js params false usages))

                 public-pem
                 (let [spki (pem->bytes public-pem)
                       params (case alg
                                :RS256 #js {:name "RSASSA-PKCS1-v1_5" :hash #js {:name "SHA-256"}}
                                :ES256 #js {:name "ECDSA" :namedCurve "P-256"}
                                (throw (ex :jwt/unsupported "Unsupported alg" {:alg alg})))
                       buf (.-buffer spki)]
                   (.importKey sub "spki" buf params false #js ["verify"]))

                 private-pem
                 (let [pkcs8 (pem->bytes private-pem)
                       params (case alg
                                :RS256 #js {:name "RSASSA-PKCS1-v1_5" :hash #js {:name "SHA-256"}}
                                :ES256 #js {:name "ECDSA" :namedCurve "P-256"}
                                (throw (ex :jwt/unsupported "Unsupported alg" {:alg alg})))
                       buf (.-buffer pkcs8)]
                   (.importKey sub "pkcs8" buf params false #js ["sign"]))

                 :else
                 (throw (ex :jwt/unsupported "Unsupported key import options" {:opts (dissoc opts :key)})))]
           {:ok result})
        (catch :default e
           {:error e}))))
   )

#?(:cljs
   (defn- hmac-params [alg]
     (case alg
       :HS256 #js {:name "HMAC" :hash #js {:name "SHA-256"}}
       :HS384 #js {:name "HMAC" :hash #js {:name "SHA-384"}}
       :HS512 #js {:name "HMAC" :hash #js {:name "SHA-512"}}
       (throw (ex :jwt/unsupported "Unsupported HMAC alg" {:alg alg}))))
   )

#?(:cljs
   (defn- rsa-params [alg]
     (case alg
       :RS256 #js {:name "RSASSA-PKCS1-v1_5" :hash #js {:name "SHA-256"}}
       (throw (ex :jwt/unsupported "Unsupported RSA alg" {:alg alg}))))
   )

#?(:cljs
   (defn- ec-params [alg]
     (case alg
       :ES256 #js {:name "ECDSA" :hash #js {:name "SHA-256"}}
       (throw (ex :jwt/unsupported "Unsupported EC alg" {:alg alg}))))
   )

#?(:cljs
   (defn- promise->chan [p]
     (let [ch (async/chan 1)]
       (.then p
              (fn [v] (async/put! ch {:ok v}) (async/close! ch))
              (fn [e] (async/put! ch {:error e}) (async/close! ch)))
       ch)))


#?(:clj
   (defn sign-async
     "Signs claims into a compact JWS.

  opts:
  - :alg one of :HS256/:HS384/:HS512/:RS256/:ES256
  - :key secret (for HS*) OR a private key (JVM PrivateKey)
  - :claims map
  - :header optional map (merged into header)

  Returns a channel yielding {:ok token} or {:error ex}." 
     [{:keys [alg key claims header] :as _opts}]
     (async/go
       (try
         (when-not alg
           (throw (ex :jwt/invalid "Missing :alg" {})))
         (when-not (map? claims)
           (throw (ex :jwt/invalid "Missing/invalid :claims" {})))
         (let [hdr (jws-header alg header)
               {:keys [input]} (signing-input hdr claims)
               sig-bytes (case alg
                          (:HS256 :HS384 :HS512) (hmac-sign-bytes alg (utf8-bytes key) input)
                          :RS256 (rsa-sign-bytes alg key input)
                          :ES256 (ec-sign-bytes alg key input)
                          (throw (ex :jwt/unsupported "Unsupported alg" {:alg alg})))
               token (let [{:keys [h p]} (signing-input hdr claims)
                           sig (b64url-encode-bytes sig-bytes)]
                       (str h "." p "." sig))]
           {:ok token})
         (catch Throwable e
           {:error e}))))

   :cljs
   (defn sign-async
     "Signs claims into a compact JWS.

  opts:
  - :alg one of :HS256/:HS384/:HS512/:RS256/:ES256
  - :key secret (for HS*) OR a private key (browser CryptoKey)
  - :claims map
  - :header optional map (merged into header)

  Returns a channel yielding {:ok token} or {:error ex}." 
     [{:keys [alg key claims header] :as _opts}]
     (async/go
       (try
         (when-not alg
           (throw (ex :jwt/invalid "Missing :alg" {})))
         (when-not (map? claims)
           (throw (ex :jwt/invalid "Missing/invalid :claims" {})))
         (let [hdr (jws-header alg header)
               {:keys [input]} (signing-input hdr claims)
               sig-bytes (do
                          (ensure-subtle!)
                          (let [sub (subtle)]
                            (case alg
                              (:HS256 :HS384 :HS512)
                              (let [key-ch (promise->chan (.importKey sub "raw" (utf8-bytes key) (hmac-params alg) false #js ["sign" "verify"]))
                                    key-res (async/<! key-ch)]
                                (when-let [e (:error key-res)]
                                  (throw e))
                                (let [crypto-key (:ok key-res)
                                      sig-ch (promise->chan (.sign sub (hmac-params alg) crypto-key (utf8-bytes input)))
                                      sig-res (async/<! sig-ch)]
                                  (when-let [e (:error sig-res)]
                                    (throw e))
                                  (js/Uint8Array. (:ok sig-res))))

                              :RS256
                              (let [sig-ch (promise->chan (.sign sub (rsa-params alg) key (utf8-bytes input)))
                                    sig-res (async/<! sig-ch)]
                                (when-let [e (:error sig-res)]
                                  (throw e))
                                (js/Uint8Array. (:ok sig-res)))

                              :ES256
                              (let [sig-ch (promise->chan (.sign sub (ec-params alg) key (utf8-bytes input)))
                                    sig-res (async/<! sig-ch)]
                                (when-let [e (:error sig-res)]
                                  (throw e))
                                ;; Some browsers return DER ECDSA signatures; ES256 JWS expects raw R||S.
                                ;; We'll extend this later if needed.
                                (js/Uint8Array. (:ok sig-res)))

                                (throw (ex :jwt/unsupported "Unsupported alg" {:alg alg})))))
               token (let [{:keys [h p]} (signing-input hdr claims)
                           sig (b64url-encode-bytes sig-bytes)]
                       (str h "." p "." sig))]
           {:ok token})
         (catch :default e
           {:error e})))))

(defn validate-claims
  "Validates common registered claims.

  opts:
  - :now-seconds (defaults to current time)
  - :leeway-seconds (defaults 0)
  - :iss expected issuer (string)
  - :aud expected audience (string)

  Returns nil if OK, or throws ex-info." 
  [claims {:keys [now-seconds leeway-seconds iss aud]
           :or {now-seconds (now-seconds)
                leeway-seconds 0}
           :as opts}]
  (when-not (map? claims)
    (throw (ex :jwt/invalid "claims must be a map" {})))
  (let [leeway (long leeway-seconds)
        now (long now-seconds)
        exp (:exp claims)
        nbf (:nbf claims)
        iat (:iat claims)]
    (when (and iss (not= iss (:iss claims)))
      (throw (ex :jwt/invalid-claims "Issuer (iss) mismatch" {:expected iss :actual (:iss claims)})))
    (when (and aud (not= aud (:aud claims)))
      (throw (ex :jwt/invalid-claims "Audience (aud) mismatch" {:expected aud :actual (:aud claims)})))
    (when (and exp (<= (+ (long exp) leeway) now))
      (throw (ex :jwt/expired "Token is expired" {:exp exp :now now :leeway leeway})))
    (when (and nbf (> (- (long nbf) leeway) now))
      (throw (ex :jwt/not-yet-valid "Token not valid yet (nbf)" {:nbf nbf :now now :leeway leeway})))
    (when (and iat (> (- (long iat) leeway) now))
      (throw (ex :jwt/invalid-claims "Token issued in the future (iat)" {:iat iat :now now :leeway leeway})))
    nil))

(defn verify-async
  "Verifies a compact JWS.

  opts:
  - :token compact JWS
  - :alg or :algs allowed algorithms (do not rely on header alone)
  - :key secret (for HS*) OR public key (JVM PublicKey, or browser CryptoKey)
  - :validate-claims? (default true)
  - validation options passed to validate-claims

  Returns channel yielding {:ok {:header .. :claims ..}} or {:error ex}." 
  [{:keys [token key validate-claims?] :as opts}]
  #?(:clj
     (async/go
       (try
         (when-not token
           (throw (ex :jwt/invalid "Missing :token" {})))
         (let [{:keys [header claims signature-bytes signing-input]} (decode token)
               _ (ensure-alg-allowed! header opts)
               alg-kw (keyword (:alg header))
               valid? (case alg-kw
                        (:HS256 :HS384 :HS512)
                        (let [expected (hmac-sign-bytes alg-kw (utf8-bytes key) signing-input)
                              provided signature-bytes]
                          (constant-time-bytes=? expected provided))

                        :RS256 (rsa-verify? alg-kw key signing-input signature-bytes)
                        :ES256 (ec-verify? alg-kw key signing-input signature-bytes)
                        (throw (ex :jwt/unsupported "Unsupported alg" {:alg alg-kw})))]
           (when-not valid?
             (throw (ex :jwt/invalid-signature "JWT signature verification failed" {})))
           (when (not= false validate-claims?)
             (validate-claims claims opts))
           {:ok {:header header
                 :claims claims}})
         (catch Throwable e
           {:error e})))

     :cljs
     (async/go
       (try
         (when-not token
           (throw (ex :jwt/invalid "Missing :token" {})))
         (let [{:keys [header claims signature-bytes signing-input]} (decode token)
               _ (ensure-alg-allowed! header opts)
               alg-kw (keyword (:alg header))
               valid?
               (do
                 (ensure-subtle!)
                 (let [sub (subtle)]
                   (case alg-kw
                     (:HS256 :HS384 :HS512)
                     (let [key-ch (promise->chan (.importKey sub "raw" (utf8-bytes key) (hmac-params alg-kw) false #js ["sign" "verify"]))
                           {:keys [ok error]} (async/<! key-ch)]
                       (when error (throw error))
                       (let [ver-ch (promise->chan (.verify sub (hmac-params alg-kw) ok signature-bytes (utf8-bytes signing-input)))
                             {:keys [ok error]} (async/<! ver-ch)]
                         (when error (throw error))
                         ok))

                     :RS256
                     (let [ver-ch (promise->chan (.verify sub (rsa-params alg-kw) key signature-bytes (utf8-bytes signing-input)))
                           {:keys [ok error]} (async/<! ver-ch)]
                       (when error (throw error))
                       ok)

                     :ES256
                     (let [ver-ch (promise->chan (.verify sub (ec-params alg-kw) key signature-bytes (utf8-bytes signing-input)))
                           {:keys [ok error]} (async/<! ver-ch)]
                       (when error (throw error))
                       ok)

                     (throw (ex :jwt/unsupported "Unsupported alg" {:alg alg-kw})))))
               ]
           (when-not valid?
             (throw (ex :jwt/invalid-signature "JWT signature verification failed" {})))
           (when (not= false validate-claims?)
             (validate-claims claims opts))
           {:ok {:header header
                 :claims claims}})
         (catch :default e
             {:error e})))))

