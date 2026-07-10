type t =
  { ephemeral_public_key : bytes;
    iv : bytes;
    ciphertext : bytes;
    tag : bytes
  }

type error =
  | Invalid_ephemeral_public_key
  | Authentication_failed
  | Invalid_box

val seal_with_ephemeral
  :  ephemeral_key:Ec.Ecdh.key_pair ->
  iv:bytes ->
  recipient_public_key:Ec.Ecdh.public_key ->
  plaintext:bytes ->
  t

val open_
  :  recipient_private_key:Ec.Ecdh.private_key ->
  t ->
  (bytes, error) result
