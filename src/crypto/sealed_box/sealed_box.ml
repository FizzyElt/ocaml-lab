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

let derive_shared_secret
      ~(private_key : Ec.Ecdh.private_key)
      ~(public_key : Ec.Ecdh.public_key)
      ~(on_error : error)
  : (bytes, error) result
  =
    try Ok (Ec.Ecdh.derive_bits ~private_key ~public_key) with
    | Invalid_argument _ -> Error on_error
;;

let ( let* ) = Result.bind

let map_gcm_seal_error = function
  | Aes.Gcm.Invalid_iv_length len -> Invalid_iv_length len
  | Aes.Gcm.Invalid_key_length _
  | Aes.Gcm.Invalid_tag_length _
  | Aes.Gcm.Authentication_failed -> Invalid_box
;;

let map_gcm_open_error = function
  | Aes.Gcm.Authentication_failed -> Authentication_failed
  | Aes.Gcm.Invalid_key_length _
  | Aes.Gcm.Invalid_iv_length _
  | Aes.Gcm.Invalid_tag_length _ -> Invalid_box
;;

let seal_with_ephemeral
      ~(ephemeral_key : Ec.Ecdh.key_pair)
      ~(iv : bytes)
      ~(recipient_public_key : Ec.Ecdh.public_key)
      ~(plaintext : bytes)
  : (t, error) result
  =
    let ephemeral_public_key =
        Ec.Ecdh.export_public_key_raw ephemeral_key.public_key
    in
    let* shared_secret =
        derive_shared_secret
          ~private_key:ephemeral_key.private_key
          ~public_key:recipient_public_key
          ~on_error:Invalid_recipient_public_key
    in
    let key = derive_key ~shared_secret ~ephemeral_public_key in
    let* (ciphertext, tag) =
        Aes.Gcm.encrypt
          ~variant:Aes.Variant.Aes_256
          ~key
          ~iv
          ~aad:ephemeral_public_key
          plaintext
        |> Result.map_error map_gcm_seal_error
    in
    Ok { ephemeral_public_key; iv; ciphertext; tag }
;;

let open_ ~(recipient_private_key : Ec.Ecdh.private_key) (box : t)
  : (bytes, error) result
  =
    let* ephemeral_public_key =
        import_ephemeral_public_key box.ephemeral_public_key
    in
    let* shared_secret =
        derive_shared_secret
          ~private_key:recipient_private_key
          ~public_key:ephemeral_public_key
          ~on_error:Invalid_box
    in
    let key =
        derive_key
          ~shared_secret
          ~ephemeral_public_key:box.ephemeral_public_key
    in
    Aes.Gcm.decrypt
      ~variant:Aes.Variant.Aes_256
      ~key
      ~iv:box.iv
      ~aad:box.ephemeral_public_key
      (box.ciphertext, box.tag)
    |> Result.map_error map_gcm_open_error
;;

let key_pair_of_scalar_hex (scalar_hex : string) : Ec.Ecdh.key_pair =
    let d = Ec.P256.scalar_of_bytes (Codec.Hex.to_bytes scalar_hex) in
    let point = Ec.P256.scalar_mult_base d in
    let private_key : Ec.Ecdh.private_key = { curve = `P256; d } in
    let public_key : Ec.Ecdh.public_key = { curve = `P256; point } in
    { public_key; private_key }
;;

let make_test_fixture () =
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
    (recipient, ephemeral, iv, plaintext)
;;

let%test "sealed box round-trip" =
    let (recipient, ephemeral, iv, plaintext) = make_test_fixture () in
    match
      seal_with_ephemeral
        ~ephemeral_key:ephemeral
        ~iv
        ~recipient_public_key:recipient.public_key
        ~plaintext
    with
    | Error _ -> false
    | Ok box ->
      ( match open_ ~recipient_private_key:recipient.private_key box with
        | Ok opened -> Bytes.equal opened plaintext
        | Error _ -> false )
;;

let%test "sealed box rejects modified tag" =
    let (recipient, ephemeral, iv, plaintext) = make_test_fixture () in
    match
      seal_with_ephemeral
        ~ephemeral_key:ephemeral
        ~iv
        ~recipient_public_key:recipient.public_key
        ~plaintext
    with
    | Error _ -> false
    | Ok box ->
      let tag = Bytes.copy box.tag in
      Bytes.set_uint8 tag 0 (Bytes.get_uint8 tag 0 lxor 0x01);
      ( match
          open_ ~recipient_private_key:recipient.private_key { box with tag }
        with
        | Error Authentication_failed -> true
        | Ok _ | Error _ -> false )
;;

let%test "sealed box rejects invalid ephemeral public key" =
    let (recipient, ephemeral, iv, plaintext) = make_test_fixture () in
    match
      seal_with_ephemeral
        ~ephemeral_key:ephemeral
        ~iv
        ~recipient_public_key:recipient.public_key
        ~plaintext
    with
    | Error _ -> false
    | Ok box ->
      let box = { box with ephemeral_public_key = Bytes.of_string "invalid" } in
      ( match open_ ~recipient_private_key:recipient.private_key box with
        | Error Invalid_ephemeral_public_key -> true
        | Ok _ | Error _ -> false )
;;

let%test "sealed box rejects empty iv and short tag as Invalid_box" =
    let (recipient, ephemeral, iv, plaintext) = make_test_fixture () in
    match
      seal_with_ephemeral
        ~ephemeral_key:ephemeral
        ~iv
        ~recipient_public_key:recipient.public_key
        ~plaintext
    with
    | Error _ -> false
    | Ok box ->
      let empty_iv_res =
          open_
            ~recipient_private_key:recipient.private_key
            { box with iv = Bytes.empty }
      in
      let short_tag_res =
          open_
            ~recipient_private_key:recipient.private_key
            { box with tag = Bytes.create 15 }
      in
      ( match (empty_iv_res, short_tag_res) with
        | (Error Invalid_box, Error Invalid_box) -> true
        | _ -> false )
;;

let%test "seal_with_ephemeral rejects empty iv and invalid recipient public key"
  =
    let (recipient, ephemeral, iv, plaintext) = make_test_fixture () in
    let bad_iv_res =
        seal_with_ephemeral
          ~ephemeral_key:ephemeral
          ~iv:Bytes.empty
          ~recipient_public_key:recipient.public_key
          ~plaintext
    in
    let bad_recipient_pub : Ec.Ecdh.public_key =
        { curve = `P256; point = Ec.P256.Infinity }
    in
    let bad_recipient_res =
        seal_with_ephemeral
          ~ephemeral_key:ephemeral
          ~iv
          ~recipient_public_key:bad_recipient_pub
          ~plaintext
    in
    match (bad_iv_res, bad_recipient_res) with
    | (Error (Invalid_iv_length 0), Error Invalid_recipient_public_key) -> true
    | _ -> false
;;
