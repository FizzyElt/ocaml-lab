(** Anonymous ephemeral-static sealed box using ECDH P-256, HKDF-SHA256, and
    AES-256-GCM. *)

type t =
  { ephemeral_public_key : bytes;
    iv : bytes;
    ciphertext : bytes;
    tag : bytes
  }

type error =
  | Invalid_ephemeral_public_key
  | Invalid_recipient_public_key
  | Invalid_iv_length of int
  | Authentication_failed
  | Invalid_box

(** [seal_with_ephemeral ~ephemeral_key ~iv ~recipient_public_key ~plaintext]
    derives a shared AES-256-GCM key via ECDH P-256 + HKDF-SHA256 (bound to the
    ephemeral public key in both HKDF salt and GCM AAD) and encrypts
    [plaintext]. *)
val seal_with_ephemeral
  :  ephemeral_key:Ec.Ecdh.key_pair ->
  iv:bytes ->
  recipient_public_key:Ec.Ecdh.public_key ->
  plaintext:bytes ->
  (t, error) result

(** [open_ ~recipient_private_key box] validates [box], re-derives the shared
    key, and verifies the GCM authentication tag before returning plaintext. *)
val open_
  :  recipient_private_key:Ec.Ecdh.private_key ->
  t ->
  (bytes, error) result
