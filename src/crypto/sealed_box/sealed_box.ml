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

let info = Bytes.of_string "ocaml-lab sealed-box p256/aes-256-gcm v1"

let derive_key ~(shared_secret : bytes) ~(ephemeral_public_key : bytes) : bytes =
    Hash.Hkdf.derive shared_secret ~salt:ephemeral_public_key ~info ~len:32
;;

let import_ephemeral_public_key (raw : bytes)
  : (Ec.Ecdh.public_key, error) result
  =
    try Ok (Ec.Ecdh.import_public_key_raw ~named_curve:`P256 raw) with
    | Invalid_argument _ -> Error Invalid_ephemeral_public_key
;;

let seal_with_ephemeral
      ~(ephemeral_key : Ec.Ecdh.key_pair)
      ~(iv : bytes)
      ~(recipient_public_key : Ec.Ecdh.public_key)
      ~(plaintext : bytes)
  : t
  =
    let ephemeral_public_key =
        Ec.Ecdh.export_public_key_raw ephemeral_key.public_key
    in

    let shared_secret =
        Ec.Ecdh.derive_bits
          ~private_key:ephemeral_key.private_key
          ~public_key:recipient_public_key
    in

    let key = derive_key ~shared_secret ~ephemeral_public_key in

    let (ciphertext, tag) =
        Aes.Gcm.encrypt
          ~variant:Aes.Variant.Aes_256
          ~key
          ~iv
          ~aad:ephemeral_public_key
          plaintext
    in

    { ephemeral_public_key; iv; ciphertext; tag }
;;

let open_ ~(recipient_private_key : Ec.Ecdh.private_key) (box : t)
  : (bytes, error) result
  =
    match import_ephemeral_public_key box.ephemeral_public_key with
    | Error err -> Error err
    | Ok ephemeral_public_key ->
      try
      let shared_secret =
          Ec.Ecdh.derive_bits
            ~private_key:recipient_private_key
            ~public_key:ephemeral_public_key
      in
      let key =
          derive_key
            ~shared_secret
            ~ephemeral_public_key:box.ephemeral_public_key
      in

      let plaintext =
          Aes.Gcm.decrypt
            ~variant:Aes.Variant.Aes_256
            ~key
            ~iv:box.iv
            ~aad:box.ephemeral_public_key
            (box.ciphertext, box.tag)
      in

      Ok plaintext
    with
    | Invalid_argument msg ->
      if String.equal msg "decrypt:fail verification tag" then
        Error Authentication_failed
      else
        Error Invalid_box
;;

let key_pair_of_scalar_hex (scalar_hex : string) : Ec.Ecdh.key_pair =
    let d = Ec.P256.scalar_of_bytes (Codec.Hex.to_bytes scalar_hex) in
    let point = Ec.P256.scalar_mult_base d in
    let private_key : Ec.Ecdh.private_key = { curve = `P256; d } in
    let public_key : Ec.Ecdh.public_key = { curve = `P256; point } in
    { public_key; private_key }
;;

let%test "sealed box round-trip" =
    let recipient =
        key_pair_of_scalar_hex
          "0000000000000000000000000000000000000000000000000000000000000001"
    in
    let ephemeral =
        key_pair_of_scalar_hex
          "0000000000000000000000000000000000000000000000000000000000000002"
    in
    let iv = Codec.Hex.to_bytes "000102030405060708090a0b" in
    let plaintext = Bytes.of_string "hello sealed box" in
    let box =
        seal_with_ephemeral
          ~ephemeral_key:ephemeral
          ~iv
          ~recipient_public_key:recipient.public_key
          ~plaintext
    in
    match open_ ~recipient_private_key:recipient.private_key box with
    | Ok opened -> Bytes.equal opened plaintext
    | Error _ -> false
;;

let%test "sealed box rejects modified tag" =
    let recipient =
        key_pair_of_scalar_hex
          "0000000000000000000000000000000000000000000000000000000000000001"
    in
    let ephemeral =
        key_pair_of_scalar_hex
          "0000000000000000000000000000000000000000000000000000000000000002"
    in
    let iv = Codec.Hex.to_bytes "000102030405060708090a0b" in
    let plaintext = Bytes.of_string "hello sealed box" in
    let box =
        seal_with_ephemeral
          ~ephemeral_key:ephemeral
          ~iv
          ~recipient_public_key:recipient.public_key
          ~plaintext
    in
    let tag = Bytes.copy box.tag in
    Bytes.set_uint8 tag 0 (Bytes.get_uint8 tag 0 lxor 0x01);
    match open_ ~recipient_private_key:recipient.private_key { box with tag } with
    | Error Authentication_failed -> true
    | Ok _ | Error _ -> false
;;

let%test "sealed box rejects invalid ephemeral public key" =
    let recipient =
        key_pair_of_scalar_hex
          "0000000000000000000000000000000000000000000000000000000000000001"
    in
    let ephemeral =
        key_pair_of_scalar_hex
          "0000000000000000000000000000000000000000000000000000000000000002"
    in
    let iv = Codec.Hex.to_bytes "000102030405060708090a0b" in
    let plaintext = Bytes.of_string "hello sealed box" in
    let box =
        seal_with_ephemeral
          ~ephemeral_key:ephemeral
          ~iv
          ~recipient_public_key:recipient.public_key
          ~plaintext
    in
    let box = { box with ephemeral_public_key = Bytes.of_string "invalid" } in
    match open_ ~recipient_private_key:recipient.private_key box with
    | Error Invalid_ephemeral_public_key -> true
    | Ok _ | Error _ -> false
;;
