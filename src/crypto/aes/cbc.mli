(** AES in Cipher Block Chaining (CBC) mode with PKCS#7 padding. *)

type error =
  | Invalid_key_length of int
  | Invalid_iv_length of int
  | Invalid_ciphertext_length of int
  | Invalid_padding

(** [encrypt ~variant ~key ~iv plaintext] pads [plaintext] with PKCS#7 and
    encrypts it under AES-CBC using a 16-byte [iv]. *)
val encrypt
  :  variant:Variant.variant ->
  key:bytes ->
  iv:bytes ->
  bytes ->
  (bytes, error) result

(** [decrypt ~variant ~key ~iv ciphertext] decrypts [ciphertext] using a 16-byte
    [iv] and removes PKCS#7 padding.

    Note: CBC mode alone does not authenticate ciphertext; verify integrity
    (e.g. Encrypt-then-MAC) before decrypting untrusted data. *)
val decrypt
  :  variant:Variant.variant ->
  key:bytes ->
  iv:bytes ->
  bytes ->
  (bytes, error) result
