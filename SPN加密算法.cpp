#include<iostream>
#include<string>
#include<cstring>
#include <algorithm>
using namespace std;
const int NR = 4;
// // 1. 4位二进制字符串 → 十进制整数 (0~15)
int bin4_to_dec(string bin) {
    int num = 0;
    for (char c : bin) {
        num = num * 2 + (c - '0');
    }
    return num;
}

// 2. 十进制整数 (0~15) → 4位二进制字符串（自动补0到4位）
string dec_to_bin4(int dec) {
    string bin;
    if (dec == 0) {
        bin = "0000";
    }
    else {
        while (dec > 0) {
            bin += (dec % 2) ? '1' : '0';
            dec /= 2;
        }
        reverse(bin.begin(), bin.end());
    }

    // 自动补前导0，保证是4位
    while (bin.size() < 4) {
        bin = "0" + bin;
    }
    return bin;
}
//s盒
const int S_BOX[16] = {
    0xE, 0x4, 0xD, 0x1, 0x2, 0xF, 0xB, 0x8,
    0x3, 0xA, 0x6, 0xC, 0x5, 0x9, 0x0, 0x7
};
//p盒
const int P_BOX[16] = {
    1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15, 4, 8, 12, 16
};
//S盒代换
void subBytes(char* state) {
    for (int i = 0; i < 16; i += 4) {
        // 1. 提取4位二进制字符串
        string bin4 = "";
        for (int j = 0; j < 4; j++) {
            bin4 += state[i + j];
        }

        // 2. 4位二进制 → 十进制整数
        int value = bin4_to_dec(bin4);

        // 3. S盒替换（S_BOX是全局的S盒数组）
        int substituted = S_BOX[value];

        // 4. 十进制整数 → 4位二进制字符串
        string result = dec_to_bin4(substituted);

        // 5. 写回state
        for (int j = 0; j < 4; j++) {
            state[i + j] = result[j];
        }
    }
}
//p盒代换
void permute(const char* input, char* output) {
    for (int i = 0; i < 16; i++) {
        output[i] = input[P_BOX[i] - 1];
    }
    output[16] = '\0';
}
//异或操作
void addRoundKey(char* state, const char* key) {
    for (int i = 0; i < 16; i++) {
        state[i] = ((state[i] - '0') ^ (key[i] - '0')) ? '1' : '0';
    }
}
//读取函数
void readtext(char* input, int length) {
    int idx = 0;
    char c;
    while (idx < length && cin.get(c)) {
        if (c == '0' || c == '1') {
            input[idx++] = c;
        }
        if (c == '\n' && idx > 0) break;
    }
    input[idx] = '\0';
}
int main() {
    char plaintext[17];
    char masterKey[33];
    char state[17];
    char temp[17];

    readtext(plaintext, 16);
    readtext(masterKey, 32);
    //密钥编排
    char roundKeys[6][17];  // K1 到 K5
    for (int r = 1; r <= NR + 1; r++) {
        int start = 4 * (r - 1);  // 0-based 起始位置
        for (int j = 0; j < 16; j++) {
            roundKeys[r][j] = masterKey[start + j];
        }
        roundKeys[r][16] = '\0';
    }
    strcpy(state, plaintext);
    //SPN算法
    for (int r = 1; r < 4; r++) {
        addRoundKey(state, roundKeys[r]);
        subBytes(state);
        permute(state, temp);
        strcpy(state, temp);
    }
   
    addRoundKey(state, roundKeys[NR]);       
    subBytes(state);                        
    addRoundKey(state, roundKeys[NR + 1]);  

    
    for (int i = 0; i < 16; i++) {
        if (i > 0 && i % 4 == 0) cout << ' ';
        cout << state[i];
    }
    cout << '\n';

    return 0;
}