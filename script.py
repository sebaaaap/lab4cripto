from Crypto.Cipher import DES, DES3, AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes
import binascii

def ajustar_bytes(clv, tam):
    c = clv.encode('utf-8')
    if len(c) < tam:
        c += get_random_bytes(tam - len(c))
        print(f"  Clave completada hasta {tam} bytes")
    elif len(c) > tam:
        c = c[:tam]
        print(f"  Clave truncada a {tam} bytes")
    return c

def des_cifrar(txt, clv, iv):
    c = DES.new(clv, DES.MODE_CBC, iv)
    return c.encrypt(pad(txt.encode('utf-8'), DES.block_size))

def des_descifrar(data, clv, iv):
    c = DES.new(clv, DES.MODE_CBC, iv)
    return unpad(c.decrypt(data), DES.block_size).decode('utf-8')

def des3_cifrar(txt, clv, iv):
    c = DES3.new(clv, DES3.MODE_CBC, iv)
    return c.encrypt(pad(txt.encode('utf-8'), DES3.block_size))

def des3_descifrar(data, clv, iv):
    c = DES3.new(clv, DES3.MODE_CBC, iv)
    return unpad(c.decrypt(data), DES3.block_size).decode('utf-8')

def aes_cifrar(txt, clv, iv):
    c = AES.new(clv, AES.MODE_CBC, iv)
    return c.encrypt(pad(txt.encode('utf-8'), AES.block_size))

def aes_descifrar(data, clv, iv):
    c = AES.new(clv, AES.MODE_CBC, iv)
    return unpad(c.decrypt(data), AES.block_size).decode('utf-8')

def hex_mostrar(data, nombre):
    print(f"{nombre}: {' '.join([binascii.hexlify(data)[i:i+2].decode() for i in range(0, len(data)*2, 2)])}")

def flujo_completo():
    msg = input("\nTexto a cifrar: ")

    clv_des = ajustar_bytes(input("\nClave DES: "), 8)
    iv_des = ajustar_bytes(input("IV DES (8 bytes): "), 8)

    clv_des3 = ajustar_bytes(input("\nClave 3DES: "), 24)
    iv_des3 = ajustar_bytes(input("IV 3DES (8 bytes): "), 8)

    clv_aes = ajustar_bytes(input("\nClave AES-256: "), 32)
    iv_aes = ajustar_bytes(input("IV AES-256 (16 bytes): "), 16)

    print("\n" + "=" * 60)
    print("RESULTADOS")

    print("\n--- DES ---")
    cifrado = des_cifrar(msg, clv_des, iv_des)
    hex_mostrar(clv_des, "Clave DES")
    hex_mostrar(iv_des, "IV DES")
    hex_mostrar(cifrado, "Cifrado DES")
    print("Descifrado:", des_descifrar(cifrado, clv_des, iv_des))

    print("\n--- 3DES ---")
    cifrado = des3_cifrar(msg, clv_des3, iv_des3)
    hex_mostrar(clv_des3, "Clave 3DES")
    hex_mostrar(iv_des3, "IV 3DES")
    hex_mostrar(cifrado, "Cifrado 3DES")
    print("Descifrado:", des3_descifrar(cifrado, clv_des3, iv_des3))

    print("\n--- AES-256 ---")
    cifrado = aes_cifrar(msg, clv_aes, iv_aes)
    hex_mostrar(clv_aes, "Clave AES-256")
    hex_mostrar(iv_aes, "IV AES-256")
    hex_mostrar(cifrado, "Cifrado AES-256")
    print("Descifrado:", aes_descifrar(cifrado, clv_aes, iv_aes))

if __name__ == "__main__":
    flujo_completo()
