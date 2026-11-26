(** Supported AES key sizes / variants. *)
type variant =
  | Aes_128
  | Aes_192
  | Aes_256

(** [key_length variant] returns the required key size in bytes (16, 24, or 32). *)
val key_length : variant -> int
