(ns cljwt.jwt-test
  (:require [cljwt.jwt :as jwt]
            [clojure.core.async :as async]
            [clojure.test :refer [deftest is testing]]))

(defn <!! [ch]
  (async/<!! ch))

(deftest hs256-roundtrip
  (testing "HS256 sign + verify"
    (let [secret "super-secret"
          {:keys [ok error]} (<!! (jwt/sign-async {:alg :HS256
                                                  :key secret
                                                  :claims {:sub "123" :admin true}}))]
      (is (nil? error))
      (is (string? ok))
      (let [{:keys [ok error]} (<!! (jwt/verify-async {:token ok
                                                      :alg :HS256
                                                      :key secret
                                                      :validate-claims? false}))]
        (is (nil? error))
        (is (= "123" (get-in ok [:claims :sub])))))))

(deftest exp-validation
  (testing "exp claim validation"
    (let [secret "s"
          now 1000
          {:keys [ok]} (<!! (jwt/sign-async {:alg :HS256
                                            :key secret
                                            :claims {:sub "1" :exp 900}}))
          {:keys [ok error]} (<!! (jwt/verify-async {:token ok
                                                    :alg :HS256
                                                    :key secret
                                                    :now-seconds now
                                                    :leeway-seconds 0
                                                    :validate-claims? true}))]
      (is (nil? ok))
      (is (some? error))
      (is (= :jwt/expired (:type (ex-data error)))))))

(deftest rs256-roundtrip
  (testing "RS256 sign + verify"
    (let [kpg (doto (java.security.KeyPairGenerator/getInstance "RSA")
                (.initialize 2048))
          kp (.generateKeyPair kpg)
          priv (.getPrivate kp)
          pub (.getPublic kp)
          {:keys [ok error]} (<!! (jwt/sign-async {:alg :RS256
                                                  :key priv
                                                  :claims {:sub "abc"}}))]
      (is (nil? error))
      (let [{:keys [ok error]} (<!! (jwt/verify-async {:token ok
                                                      :alg :RS256
                                                      :key pub
                                                      :validate-claims? false}))]
        (is (nil? error))
        (is (= "abc" (get-in ok [:claims :sub])))))))

(deftest es256-roundtrip
  (testing "ES256 sign + verify"
    (let [kpg (doto (java.security.KeyPairGenerator/getInstance "EC")
                (.initialize (java.security.spec.ECGenParameterSpec. "secp256r1")))
          kp (.generateKeyPair kpg)
          priv (.getPrivate kp)
          pub (.getPublic kp)
          {:keys [ok error]} (<!! (jwt/sign-async {:alg :ES256
                                                  :key priv
                                                  :claims {:sub "ecdsa"}}))]
      (is (nil? error))
      (let [{:keys [ok error]} (<!! (jwt/verify-async {:token ok
                                                      :alg :ES256
                                                      :key pub
                                                      :validate-claims? false}))]
        (is (nil? error))
        (is (= "ecdsa" (get-in ok [:claims :sub])))))))

(deftest reject-none
  (testing "alg=none is rejected"
    (let [token "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMjMifQ." 
          {:keys [ok error]} (<!! (jwt/verify-async {:token token
                                                    :algs [:HS256 :RS256 :ES256]
                                                    :key "x"
                                                    :validate-claims? false}))]
      (is (nil? ok))
      (is (some? error))
      (is (= :jwt/unsupported (:type (ex-data error)))))))
