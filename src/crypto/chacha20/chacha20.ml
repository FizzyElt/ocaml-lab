type key = Key of bytes
type nonce = Nonce of bytes

type error =
  | Invalid_key_length of int
  | Invalid_nonce_length of int
  | Counter_overflow

let key_of_bytes bytes =
    let length = Bytes.length bytes in
    if length = 32 then
      Ok (Key (Bytes.copy bytes))
    else
      Error (Invalid_key_length length)
;;

let nonce_of_bytes bytes =
    let length = Bytes.length bytes in
    if length = 12 then
      Ok (Nonce (Bytes.copy bytes))
    else
      Error (Invalid_nonce_length length)
;;

let blocks_needed length =
    if length = 0 then
      0
    else
      1 + ((length - 1) / 64)
;;

let uint32_to_int64 value = Int64.logand (Int64.of_int32 value) 0xffff_ffffL

let counter_has_capacity ~initial_counter ~blocks =
    let counter = uint32_to_int64 initial_counter in
    let available = Int64.sub 0x1_0000_0000L counter in
    Int64.of_int blocks <= available
;;

let crypt
      ~(key : key)
      ~(nonce : nonce)
      ~(initial_counter : int32)
      (input : bytes)
  =
    let (Key key_bytes) = key in
    let (Nonce nonce_bytes) = nonce in
    let length = Bytes.length input in
    let blocks = blocks_needed length in

    if not (counter_has_capacity ~initial_counter ~blocks) then
      Error Counter_overflow
    else begin
      let output = Bytes.create length in

      for block_index = 0 to blocks - 1 do
        let offset = block_index * 64 in
        let chunk_length = min 64 (length - offset) in
        let counter = Int32.add initial_counter (Int32.of_int block_index) in
        let keystream = Core.block ~key:key_bytes ~counter ~nonce:nonce_bytes in

        for i = 0 to chunk_length - 1 do
          let encrypted_byte =
              Bytes.get_uint8 input (offset + i)
              lxor Bytes.get_uint8 keystream i
          in
          Bytes.set_uint8 output (offset + i) encrypted_byte
        done
      done;

      Ok output
    end
;;

let%test "key length validation" =
    match (key_of_bytes (Bytes.create 31), key_of_bytes (Bytes.create 33)) with
    | (Error (Invalid_key_length 31), Error (Invalid_key_length 33)) -> true
    | _ -> false
;;

let%test "nonce length validation" =
    match
      (nonce_of_bytes (Bytes.create 11), nonce_of_bytes (Bytes.create 13))
    with
    | (Error (Invalid_nonce_length 11), Error (Invalid_nonce_length 13)) -> true
    | _ -> false
;;

let%test "key and nonce constructors copy their inputs" =
    let key_input = Bytes.make 32 '\x11' in
    let nonce_input = Bytes.make 12 '\x22' in
    match (key_of_bytes key_input, nonce_of_bytes nonce_input) with
    | (Ok (Key key), Ok (Nonce nonce)) ->
      Bytes.set key_input 0 '\xff';
      Bytes.set nonce_input 0 '\xff';
      Bytes.get key 0 = '\x11' && Bytes.get nonce 0 = '\x22'
    | _ -> false
;;

let%test "blocks needed at 64-byte boundaries" =
    blocks_needed 0 = 0
    && blocks_needed 1 = 1
    && blocks_needed 64 = 1
    && blocks_needed 65 = 2
    && blocks_needed 128 = 2
    && blocks_needed 129 = 3
;;

let%test "counter capacity at uint32 upper boundary" =
    counter_has_capacity ~initial_counter:0xffffffffl ~blocks:0
    && counter_has_capacity ~initial_counter:0xffffffffl ~blocks:1
    && (not (counter_has_capacity ~initial_counter:0xffffffffl ~blocks:2))
    && counter_has_capacity ~initial_counter:0xfffffffel ~blocks:2
    && not (counter_has_capacity ~initial_counter:0xfffffffel ~blocks:3)
;;

let rfc_8439_key () =
    Codec.Hex.to_bytes
      "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
;;

let rfc_8439_nonce () = Codec.Hex.to_bytes "000000000000004a00000000"

let rfc_8439_plaintext () =
    Codec.Hex.to_bytes
      "4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f66202739393a204966204920636f756c64206f6666657220796f75206f6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73637265656e20776f756c642062652069742e"
;;

let rfc_8439_ciphertext () =
    Codec.Hex.to_bytes
      "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab77937365af90bbf74a35be6b40b8eedf2785e42874d"
;;

let%test "encrypt RFC 8439 section 2.4.2" =
    match
      (key_of_bytes (rfc_8439_key ()), nonce_of_bytes (rfc_8439_nonce ()))
    with
    | (Ok key, Ok nonce) ->
      ( match crypt ~key ~nonce ~initial_counter:1l (rfc_8439_plaintext ()) with
        | Ok ciphertext -> Bytes.equal ciphertext (rfc_8439_ciphertext ())
        | Error _ -> false )
    | _ -> false
;;

let%test "crypt decrypts by applying the same keystream" =
    match
      (key_of_bytes (rfc_8439_key ()), nonce_of_bytes (rfc_8439_nonce ()))
    with
    | (Ok key, Ok nonce) ->
      ( match crypt ~key ~nonce ~initial_counter:1l (rfc_8439_ciphertext ()) with
        | Ok plaintext -> Bytes.equal plaintext (rfc_8439_plaintext ())
        | Error _ -> false )
    | _ -> false
;;

let%test "crypt rejects counter overflow" =
    match
      (key_of_bytes (Bytes.create 32), nonce_of_bytes (Bytes.create 12))
    with
    | (Ok key, Ok nonce) ->
      let one_block =
          crypt ~key ~nonce ~initial_counter:0xffffffffl (Bytes.create 64)
      in
      let two_blocks =
          crypt ~key ~nonce ~initial_counter:0xffffffffl (Bytes.create 65)
      in
      ( match (one_block, two_blocks) with
        | (Ok output, Error Counter_overflow) -> Bytes.length output = 64
        | _ -> false )
    | _ -> false
;;
