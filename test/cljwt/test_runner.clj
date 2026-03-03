(ns cljwt.test-runner
  (:require [clojure.test :as t]))

(defn -main [& _]
  (require 'cljwt.jwt-test)
  (let [result (t/run-tests 'cljwt.jwt-test)]
    (when (pos? (+ (:fail result) (:error result)))
      (System/exit 1))))
