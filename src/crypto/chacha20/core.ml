type word = int32

let rotate_left (x : word) n =
    Int32.logor (Int32.shift_left x n) (Int32.shift_right_logical x (32 - n))
;;

let quarter_round (a : word) (b : word) (c : word) (d : word) =
    let a = Int32.add a b in
    let d = rotate_left (Int32.logxor d a) 16 in

    let c = Int32.add c d in
    let b = rotate_left (Int32.logxor b c) 12 in

    let a = Int32.add a b in
    let d = rotate_left (Int32.logxor d a) 8 in

    let c = Int32.add c d in
    let b = rotate_left (Int32.logxor b c) 7 in

    (a, b, c, d)
;;

let quarter_round_state state ai bi ci di =
    let (a, b, c, d) =
        quarter_round state.(ai) state.(bi) state.(ci) state.(di)
    in
    state.(ai) <- a;
    state.(bi) <- b;
    state.(ci) <- c;
    state.(di) <- d
;;

let inner_block state =
    (* Column rounds *)
    quarter_round_state state 0 4 8 12;
    quarter_round_state state 1 5 9 13;
    quarter_round_state state 2 6 10 14;
    quarter_round_state state 3 7 11 15;
    (*  Diagonal rounds *)
    quarter_round_state state 0 5 10 15;
    quarter_round_state state 1 6 11 12;
    quarter_round_state state 2 7 8 13;
    quarter_round_state state 3 4 9 14
;;

let initial_state ~(key : bytes) ~(counter : int32) ~(nonce : bytes)
  : word array
  =
    let state = Array.make 16 Int32.zero in

    state.(0) <- 0x61707865l;
    state.(1) <- 0x3320646el;
    state.(2) <- 0x79622d32l;
    state.(3) <- 0x6b206574l;

    for i = 4 to 11 do
      let v = Bytes.get_int32_le key ((i - 4) * 4) in
      state.(i) <- v
    done;

    state.(12) <- counter;

    for i = 13 to 15 do
      let v = Bytes.get_int32_le nonce ((i - 13) * 4) in
      state.(i) <- v
    done;

    state
;;

let serialize_state (state : word array) : bytes =
    let output = Bytes.create 64 in
    for i = 0 to 15 do
      Bytes.set_int32_le output (i * 4) state.(i)
    done;
    output
;;

let block ~(key : bytes) ~(counter : int32) ~(nonce : bytes) : bytes =
    let state = initial_state ~key ~counter ~nonce in
    let init_state = Array.copy state in

    for _ = 1 to 10 do
      inner_block state
    done;

    for i = 0 to 15 do
      let a = state.(i) in
      let b = init_state.(i) in

      state.(i) <- Int32.add a b
    done;

    serialize_state state
;;

let%test "quarter_round" =
    let a = 0x11111111l in
    let b = 0x01020304l in
    let c = 0x9b8d6f43l in
    let d = 0x01234567l in
    let (a', b', c', d') = quarter_round a b c d in

    a' = 0xea2a92f4l && b' = 0xcb1cf8cel && c' = 0x4581472el && d' = 0x5881c4bbl
;;

let%test "chacha20 block RFC 8439 section 2.3.2" =
    let key =
        Codec.Hex.to_bytes
          "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    in
    let nonce = Codec.Hex.to_bytes "000000090000004a00000000" in
    let expected =
        Codec.Hex.to_bytes
          "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4ed2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"
    in
    Bytes.equal (block ~key ~counter:1l ~nonce) expected
;;
