type variant =
  | Aes_128
  | Aes_192
  | Aes_256

let key_length = function
  | Aes_128 -> 16
  | Aes_192 -> 24
  | Aes_256 -> 32
;;
