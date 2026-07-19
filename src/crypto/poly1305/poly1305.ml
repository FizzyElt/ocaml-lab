open Util.Bytes_util

type one_time_key = One_time_key of bytes
type tag = Tag of bytes

type error =
  | Invalid_key_length of int
  | Invalid_tag_length of int

let one_time_key_of_bytes bytes =
    let length = Bytes.length bytes in
    if length = 32 then
      Ok (One_time_key (Bytes.copy bytes))
    else
      Error (Invalid_key_length length)
;;

let tag_of_bytes bytes =
    let length = Bytes.length bytes in
    if length = 16 then
      Ok (Tag (Bytes.copy bytes))
    else
      Error (Invalid_tag_length length)
;;

let tag_to_bytes (Tag bytes) = Bytes.copy bytes

let z_of_le_bytes (bytes : bytes) ~offset ~length =
    let result = ref Z.zero in

    for i = 0 to length - 1 do
      let byte = Bytes.get_uint8 bytes (offset + i) in
      result := Z.add !result (Z.shift_left (Z.of_int byte) (i * 8))
    done;

    !result
;;

let z_to_le_bytes ~length value =
    let output = Bytes.create length in

    for i = 0 to length - 1 do
      let byte = Z.extract value (i * 8) 8 |> Z.to_int in
      Bytes.set_uint8 output i byte
    done;

    output
;;

let clamp_r bytes =
    let r = Bytes.copy bytes in

    List.iter
      (fun i -> Bytes.set_uint8 r i (Bytes.get_uint8 r i land 15))
      [ 3; 7; 11; 15 ];

    List.iter
      (fun i -> Bytes.set_uint8 r i (Bytes.get_uint8 r i land 252))
      [ 4; 8; 12 ];

    r
;;

let p = Z.sub (Z.shift_left Z.one 130) (Z.of_int 5)

let modulus_128 = Z.shift_left Z.one 128

let authenticate ~(key : one_time_key) ~(message : bytes) : tag =
    let (One_time_key key_bytes) = key in
    let r =
        Bytes.sub key_bytes 0 16
        |> clamp_r
        |> fun bytes -> z_of_le_bytes bytes ~offset:0 ~length:16
    in

    let s = z_of_le_bytes key_bytes ~offset:16 ~length:16 in

    let accumulator = ref Z.zero in
    let offset = ref 0 in

    while !offset < Bytes.length message do
      let block_length = min 16 (Bytes.length message - !offset) in

      let n =
          Z.add
            (z_of_le_bytes message ~offset:!offset ~length:block_length)
            (Z.shift_left Z.one (block_length * 8))
      in

      accumulator := Z.erem (Z.mul (Z.add !accumulator n) r) p;
      offset := !offset + block_length
    done;

    let tag_value = Z.erem (Z.add !accumulator s) modulus_128 in

    Tag (z_to_le_bytes ~length:16 tag_value)
;;

let verify ~key ~message ~tag:(Tag provided) =
    let (Tag expected) = authenticate ~key ~message in
    equal_bytes_ct expected provided
;;

let%test "one-time key length validation" =
    match
      ( one_time_key_of_bytes (Bytes.create 31),
        one_time_key_of_bytes (Bytes.create 32),
        one_time_key_of_bytes (Bytes.create 33) )
    with
    | (Error (Invalid_key_length 31), Ok _, Error (Invalid_key_length 33)) ->
      true
    | _ -> false
;;

let%test "tag length validation" =
    match
      ( tag_of_bytes (Bytes.create 15),
        tag_of_bytes (Bytes.create 16),
        tag_of_bytes (Bytes.create 17) )
    with
    | (Error (Invalid_tag_length 15), Ok _, Error (Invalid_tag_length 17)) ->
      true
    | _ -> false
;;

let%test "constructors and serializers copy their inputs" =
    let key_input = Bytes.make 32 '\x11' in
    let tag_input = Bytes.make 16 '\x22' in
    match (one_time_key_of_bytes key_input, tag_of_bytes tag_input) with
    | (Ok (One_time_key key), Ok tag) ->
      Bytes.set key_input 0 '\xff';
      Bytes.set tag_input 0 '\xff';
      let serialized_tag = tag_to_bytes tag in
      Bytes.set serialized_tag 0 '\xee';
      Bytes.get key 0 = '\x11' && Bytes.get (tag_to_bytes tag) 0 = '\x22'
    | _ -> false
;;

let%test "Poly1305 RFC 8439 section 2.5.2" =
    let key_bytes =
        Codec.Hex.to_bytes
          "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b"
    in
    let message = Bytes.of_string "Cryptographic Forum Research Group" in
    let expected = Codec.Hex.to_bytes "a8061dc1305136c6c22b8baf0c0127a9" in
    match one_time_key_of_bytes key_bytes with
    | Error _ -> false
    | Ok key ->
      authenticate ~key ~message |> tag_to_bytes |> Bytes.equal expected
;;
