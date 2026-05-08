#include <iostream>
#include <vector>
#include <cstring>
#include <iomanip>
#include <string>
#include <sstream>

using namespace std;

// AES-128参数
const int Nb = 4;           // 状态列数
const int Nk = 4;           // 密钥字数（128/32=4）
const int Nr = 10;          // 轮数

// S盒（16x16矩阵）
const unsigned char s_box[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
};

// 轮常数
const unsigned char Rcon[10][4] = {
    {0x01, 0x00, 0x00, 0x00}, {0x02, 0x00, 0x00, 0x00},
    {0x04, 0x00, 0x00, 0x00}, {0x08, 0x00, 0x00, 0x00},
    {0x10, 0x00, 0x00, 0x00}, {0x20, 0x00, 0x00, 0x00},
    {0x40, 0x00, 0x00, 0x00}, {0x80, 0x00, 0x00, 0x00},
    {0x1b, 0x00, 0x00, 0x00}, {0x36, 0x00, 0x00, 0x00}
};

// 将十六进制字符串转换为字节数组
bool HexStringToBytes(const string& hex, unsigned char* bytes, int expectedLen) {
    if (hex.length() != expectedLen * 2) {
        cout << "错误：输入长度不正确，需要 " << expectedLen << " 字节（" << expectedLen * 2 << " 个十六进制字符）" << endl;
        return false;
    }
    
    for (int i = 0; i < expectedLen; i++) {
        string byteStr = hex.substr(i * 2, 2);
        char* endPtr;
        long val = strtol(byteStr.c_str(), &endPtr, 16);
        if (*endPtr != '\0') {
            cout << "错误：无效的十六进制字符" << endl;
            return false;
        }
        bytes[i] = (unsigned char)val;
    }
    return true;
}

// 有限域GF(2^8)中的乘法（使用xtime算法）
unsigned char FieldMult(unsigned char a, unsigned char b) {
    unsigned char p = 0;
    unsigned char carry;
    
    for (int i = 0; i < 8; i++) {
        if (b & 1)
            p ^= a;
        carry = a & 0x80;
        a <<= 1;
        if (carry)
            a ^= 0x1b;
        b >>= 1;
    }
    return p;
}

// SubBytes操作：使用S盒对每个字节进行代换
void SubBytes(unsigned char state[4][4]) {
    for (int i = 0; i < 4; i++) {
        for (int j = 0; j < 4; j++) {
            state[i][j] = s_box[state[i][j]];
        }
    }
}

// ShiftRows操作：循环左移行
void ShiftRows(unsigned char state[4][4]) {
    unsigned char temp;
    
    // 第1行左移1字节
    temp = state[1][0];
    state[1][0] = state[1][1];
    state[1][1] = state[1][2];
    state[1][2] = state[1][3];
    state[1][3] = temp;
    
    // 第2行左移2字节
    temp = state[2][0];
    state[2][0] = state[2][2];
    state[2][2] = temp;
    temp = state[2][1];
    state[2][1] = state[2][3];
    state[2][3] = temp;
    
    // 第3行左移3字节
    temp = state[3][3];
    state[3][3] = state[3][2];
    state[3][2] = state[3][1];
    state[3][1] = state[3][0];
    state[3][0] = temp;
}

// MixColumns操作：对每一列进行矩阵乘法
void MixColumns(unsigned char state[4][4]) {
    unsigned char t[4];
    
    for (int c = 0; c < 4; c++) {
        t[0] = state[0][c];
        t[1] = state[1][c];
        t[2] = state[2][c];
        t[3] = state[3][c];
        
        // 矩阵乘法：新列 = 矩阵 × 旧列
        state[0][c] = FieldMult(0x02, t[0]) ^ FieldMult(0x03, t[1]) ^ t[2] ^ t[3];
        state[1][c] = t[0] ^ FieldMult(0x02, t[1]) ^ FieldMult(0x03, t[2]) ^ t[3];
        state[2][c] = t[0] ^ t[1] ^ FieldMult(0x02, t[2]) ^ FieldMult(0x03, t[3]);
        state[3][c] = FieldMult(0x03, t[0]) ^ t[1] ^ t[2] ^ FieldMult(0x02, t[3]);
    }
}

// AddRoundKey操作：将轮密钥与状态异或
void AddRoundKey(unsigned char state[4][4], unsigned char roundKey[4][4]) {
    for (int i = 0; i < 4; i++) {
        for (int j = 0; j < 4; j++) {
            state[i][j] ^= roundKey[i][j];
        }
    }
}

// RotWord：循环左移一个字（4字节）
void RotWord(unsigned char word[4]) {
    unsigned char temp = word[0];
    word[0] = word[1];
    word[1] = word[2];
    word[2] = word[3];
    word[3] = temp;
}

// SubWord：对字应用S盒
void SubWord(unsigned char word[4]) {
    for (int i = 0; i < 4; i++) {
        word[i] = s_box[word[i]];
    }
}

// 密钥扩展：从128位种子密钥生成11个轮密钥（44个字）
void KeyExpansion(const unsigned char key[16], unsigned char w[44][4]) {
    // 前Nk个字直接来自密钥
    for (int i = 0; i < Nk; i++) {
        w[i][0] = key[4 * i];
        w[i][1] = key[4 * i + 1];
        w[i][2] = key[4 * i + 2];
        w[i][3] = key[4 * i + 3];
    }
    
    for (int i = Nk; i < 4 * (Nr + 1); i++) {
        unsigned char temp[4];
        temp[0] = w[i - 1][0];
        temp[1] = w[i - 1][1];
        temp[2] = w[i - 1][2];
        temp[3] = w[i - 1][3];
        
        if (i % Nk == 0) {
            RotWord(temp);
            SubWord(temp);
            // 与轮常数异或
            temp[0] ^= Rcon[i / Nk - 1][0];
            temp[1] ^= Rcon[i / Nk - 1][1];
            temp[2] ^= Rcon[i / Nk - 1][2];
            temp[3] ^= Rcon[i / Nk - 1][3];
        }
        
        w[i][0] = w[i - Nk][0] ^ temp[0];
        w[i][1] = w[i - Nk][1] ^ temp[1];
        w[i][2] = w[i - Nk][2] ^ temp[2];
        w[i][3] = w[i - Nk][3] ^ temp[3];
    }
}

// 获取第round轮密钥
void GetRoundKey(unsigned char w[44][4], int round, unsigned char roundKey[4][4]) {
    int start = round * 4;
    for (int i = 0; i < 4; i++) {
        for (int j = 0; j < 4; j++) {
            roundKey[j][i] = w[start + i][j];
        }
    }
}

// AES-128加密函数
void AES128Encrypt(const unsigned char plaintext[16], const unsigned char key[16], unsigned char ciphertext[16]) {
    unsigned char state[4][4];
    unsigned char w[44][4];
    unsigned char roundKey[4][4];
    
    // 初始化状态：将明文按列填充到state中
    for (int i = 0; i < 4; i++) {
        for (int j = 0; j < 4; j++) {
            state[j][i] = plaintext[4 * i + j];
        }
    }
    
    // 密钥扩展
    KeyExpansion(key, w);
    
    // 初始轮：AddRoundKey
    GetRoundKey(w, 0, roundKey);
    AddRoundKey(state, roundKey);
    
    // 前Nr-1轮
    for (int round = 1; round < Nr; round++) {
        SubBytes(state);
        ShiftRows(state);
        MixColumns(state);
        GetRoundKey(w, round, roundKey);
        AddRoundKey(state, roundKey);
    }
    
    // 最后一轮（没有MixColumns）
    SubBytes(state);
    ShiftRows(state);
    GetRoundKey(w, Nr, roundKey);
    AddRoundKey(state, roundKey);
    
    // 将state输出为密文
    for (int i = 0; i < 4; i++) {
        for (int j = 0; j < 4; j++) {
            ciphertext[4 * i + j] = state[j][i];
        }
    }
}

// 辅助函数：打印字节数组（十六进制大写）
void PrintBytes(const unsigned char* data, int len, const char* label) {
    cout << label << ": ";
    for (int i = 0; i < len; i++) {
        cout << hex << uppercase << setw(2) << setfill('0') << (int)data[i] << " ";
    }
    cout << dec << nouppercase << endl;
}
string BytesToHexString(const unsigned char* data, int len) {
    stringstream ss;
    ss << hex << uppercase;
    for (int i = 0; i < len; i++) {
        ss << setw(2) << setfill('0') << (int)data[i];
    }
    return ss.str();
}
// 主函数 - 支持用户输入
int main() {
    string keyHex, plaintextHex;
    unsigned char key[16];
    unsigned char plaintext[16];
    unsigned char ciphertext[16];
    cin >> keyHex;
    cin >> plaintextHex;
    
    // 转换输入
    if (!HexStringToBytes(keyHex, key, 16)) {
        return 1;
    }
    if (!HexStringToBytes(plaintextHex, plaintext, 16)) {
        return 1;
    }
    
    AES128Encrypt(plaintext, key, ciphertext);
    
    cout<< BytesToHexString(ciphertext, 16) << endl;
    
    return 0;
}