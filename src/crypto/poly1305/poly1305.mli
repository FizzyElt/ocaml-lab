(** Poly1305 one-time authenticator as specified by RFC 8439 section 2.5. *)

(** A 32-byte key that must be used for exactly one message. *)
type one_time_key

(** A 16-byte Poly1305 authentication tag. *)
type tag

type error =
  | Invalid_key_length of int
  | Invalid_tag_length of int

(** [one_time_key_of_bytes bytes] validates and copies a 32-byte key.

    Reusing the resulting key for more than one distinct message breaks
    Poly1305's security. *)
val one_time_key_of_bytes : bytes -> (one_time_key, error) result

(** [tag_of_bytes bytes] validates and copies a 16-byte tag received from an
    untrusted boundary. *)
val tag_of_bytes : bytes -> (tag, error) result

(** [tag_to_bytes tag] returns a copy of the serialized 16-byte tag. *)
val tag_to_bytes : tag -> bytes

(** [authenticate ~key ~message] computes the 16-byte authentication tag for
    [message]. The caller must never reuse [key] for another message. *)
val authenticate : key:one_time_key -> message:bytes -> tag

(** [verify ~key ~message ~tag] recomputes and compares the tag in constant
    time. The caller must never reuse [key] for another message. *)
val verify : key:one_time_key -> message:bytes -> tag:tag -> bool
