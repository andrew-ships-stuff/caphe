(ns fixtures
  (:require [clojure.edn :as edn]))

(defn parse [source]
  (edn/read-string source))
