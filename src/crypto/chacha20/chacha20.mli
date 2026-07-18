type key
type nonce

type error =
  | Invalid_key_length of int
  | Invalid_nonce_length of int
  | Counter_overflow

val key_of_bytes : bytes -> (key, error) result
val nonce_of_bytes : bytes -> (nonce, error) result

val crypt
  :  key:key
  -> nonce:nonce
  -> initial_counter:int32
  -> bytes
  -> (bytes, error) result
