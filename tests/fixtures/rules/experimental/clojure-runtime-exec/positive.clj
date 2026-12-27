(ns fixtures)

(defn run [cmd]
  (.exec (Runtime/getRuntime) cmd))