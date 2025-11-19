from binascii import unhexlify, hexlify
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

BLOCK_SIZE = 16  # AES block size
KEY = b"this_is_16_bytes"

CIPHERTEXT_HEX = (
    "746869735f69735f31365f6279746573"
    "9404628dcdf3f003482b3b0648bd920b"
    "3f60e13e89fa6950d3340adbbbb41c12"
    "b3d1d97ef97860e9df7ec0d31d13839a"
    "e17b3be8f69921a07627021af16430e1"
)

def padding_oracle(ciphertext: bytes) -> bool:
    """უკანა ბლოკის გაშიფვრის შემდეგ ამოწმებს არის თუ არა PKCS#7 padding სწორი"""
    if len(ciphertext) % BLOCK_SIZE != 0:
        return False
    try:
        iv = ciphertext[:BLOCK_SIZE]
        ct = ciphertext[BLOCK_SIZE:]
        cipher = Cipher(algorithms.AES(KEY), modes.CBC(iv))
        decryptor = cipher.decryptor()
        decrypted = decryptor.update(ct) + decryptor.finalize()

        unpadder = padding.PKCS7(BLOCK_SIZE * 8).unpadder()
        unpadder.update(decrypted)
        unpadder.finalize()
        return True
    except:
        return False


# ==================== Task 2 ====================
def split_blocks(data: bytes, block_size: int = BLOCK_SIZE) -> list[bytes]:
    """ციფრტექსტს ყოფს 16-ბაიტიან ბლოკებად"""
    return [data[i:i + block_size] for i in range(0, len(data), block_size)]


# ==================== Task 3 ====================
def decrypt_block(prev_block: bytes, target_block: bytes) -> bytes:
    """გაშიფრავს ერთ ბლოკს padding oracle attack-ით"""
    assert len(prev_block) == len(target_block) == BLOCK_SIZE

    plaintext = bytearray(BLOCK_SIZE)
    intermediate = bytearray(BLOCK_SIZE)  # I_i = Dec(K, C_i)

    # ვიწყებთ ბოლო ბაიტიდან
    for byte_pos in range(BLOCK_SIZE - 1, -1, -1):
        padding_value = BLOCK_SIZE - byte_pos  # 1, 2, 3, ..., 16

        # ვამზადებთ fake previous block-ს
        fake_prev = bytearray(prev_block)

        # უკვე გამოცნობილი ბაიტებისთვის ვდებთ სასურველ padding-ს
        for j in range(byte_pos + 1, BLOCK_SIZE):
            fake_prev[j] = intermediate[j] ^ padding_value

        # ვცდით 0..255-მდე ყველა შესაძლო ბაიტს
        found = False
        for guess in range(256):
            fake_prev[byte_pos] = guess

            # შევქმნათ ახალი ციფრტექსტი: fake_prev + target_block + დანარჩენი (საჭირო არაა მთლიანი)
            test_ct = bytes(fake_prev) + target_block
            if padding_oracle(test_ct):
                # თუ padding სწორია → გამოვიცანით სწორი intermediate ბაიტი
                intermediate[byte_pos] = guess ^ padding_value
                found = True
                break

        if not found:
            raise Exception(f"ვერ მოიძებნა ბაიტი პოზიციაზე {byte_pos}")

    # plaintext = intermediate XOR prev_block
    for i in range(BLOCK_SIZE):
        plaintext[i] = intermediate[i] ^ prev_block[i]

    return bytes(plaintext)


# ==================== Task 4 ====================
def padding_oracle_attack(ciphertext: bytes) -> bytes:
    """სრული შეტევა მთელ ციფრტექსტზე"""
    if len(ciphertext) % BLOCK_SIZE != 0:
        raise ValueError("Ciphertext length must be multiple of block size")

    blocks = split_blocks(ciphertext)
    plaintext_blocks = []

    # ვიწყებთ ბოლო ბლოკიდან
    for i in range(len(blocks) - 1, 0, -1):
        prev_block = blocks[i - 1]
        target_block = blocks[i]
        plain_block = decrypt_block(prev_block, target_block)
        plaintext_blocks.append(plain_block)

    # პირველი ბლოკი იხსნება IV-სთან
    plain_first = decrypt_block(blocks[0], blocks[1])
    plaintext_blocks.append(plain_first)

    # ვაბრუნებთ უკუღმა რადგან ზემოთ ბოლოდან დავიწყეთ
    plaintext_blocks.reverse()
    return b''.join(plaintext_blocks)


# ==================== Task 5 ====================
def unpad_and_decode(plaintext: bytes) -> str:
    """PKCS#7 padding-ის მოხსნა და UTF-8-ად გაშიფვრა"""
    try:
        unpadder = padding.PKCS7(BLOCK_SIZE * 8).unpadder()
        unpadded = unpadder.update(plaintext) + unpadder.finalize()
        return unpadded.decode('utf-8', errors='ignore')
    except:
        return plaintext.decode('utf-8', errors='replace')


# ==================== Main ====================
if __name__ == "__main__":
    try:
        ciphertext = unhexlify(CIPHERTEXT_HEX)
        print(f"[*] ციფრტექსტის სიგრძე: {len(ciphertext)} ბაიტი")
        print(f"[*] IV: {ciphertext[:BLOCK_SIZE].hex()}")

        recovered = padding_oracle_attack(ciphertext)

        print("\n[+] გაშიფვრა წარმატებით დასრულდა!")
        print(f"    Raw ბაიტები: {recovered}")
        print(f"    Hex: {recovered.hex()}")

        decoded = unpad_and_decode(recovered)
        print("\n[+] საბოლოო ტექსტი:")
        print(decoded)

    except Exception as e:
        print(f"\n[!] შეცდომა: {e}")
        import traceback
        traceback.print_exc()