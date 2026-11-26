(** AES in Galois/Counter Mode (GCM) as specified by NIST SP 800-38D. *)

type error =
  | Invalid_key_length of int
  | Invalid_iv_length of int
  | Invalid_tag_length of int
  | Authentication_failed

(** [encrypt ~variant ~key ~iv ~aad plaintext] encrypts [plaintext] and
    authenticates both [aad] and the resulting ciphertext, returning
    [(ciphertext, 16-byte tag)].

    Per NIST SP 800-38D, [iv] must be non-empty (12 bytes is recommended), and
    a [(key, iv)] pair must never be reused. *)
val encrypt
  :  variant:Variant.variant ->
  key:bytes ->
  iv:bytes ->
  aad:bytes ->
  bytes ->
  (bytes * bytes, error) result

(** [decrypt ~variant ~key ~iv ~aad (ciphertext, tag)] verifies the 16-byte
    [tag] in constant time before decrypting [ciphertext]. *)
val decrypt
  :  variant:Variant.variant ->
  key:bytes ->
  iv:bytes ->
  aad:bytes ->
  bytes * bytes ->
  (bytes, error) result
