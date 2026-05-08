#include <iostream>
#include <string>
#include <cstring>
#include <algorithm>
#include <vector>
#include <utility>
#include <cstdlib>
#include <ctime>
#include <fstream> 
using namespace std;

const int NR = 4;
const int SAMPLE_CNT = 8000;

int bin4_to_dec(string bin) {
    int num = 0;
    for (char c : bin) num = num * 2 + (c - '0');
    return num;
}

string dec_to_bin4(int dec) {
    string bin;
    if (dec == 0) bin = "0000";
    else {
        while (dec > 0) {
            bin += (dec % 2) ? '1' : '0';
            dec /= 2;
        }
        reverse(bin.begin(), bin.end());
    }
    while (bin.size() < 4) bin = "0" + bin;
    return bin;
}

const int S_BOX[16] = {
    0xE, 0x4, 0xD, 0x1, 0x2, 0xF, 0xB, 0x8,
    0x3, 0xA, 0x6, 0xC, 0x5, 0x9, 0x0, 0x7
};

const int INV_S_BOX[16] = {
    14,3,4,8,1,12,10,15,7,13,9,6,11,2,0,5
};

const int P_BOX[16] = {
    1,5,9,13,2,6,10,14,3,7,11,15,4,8,12,16
};

void subBytes(char* state) {
    for (int i = 0; i < 16; i += 4) {
        string bin4;
        for (int j = 0; j < 4; j++) bin4 += state[i + j];
        int val = bin4_to_dec(bin4);
        string res = dec_to_bin4(S_BOX[val]);
        for (int j = 0; j < 4; j++) state[i + j] = res[j];
    }
}

void inv_subBytes(char* state) {
    for (int i = 0; i < 16; i += 4) {
        string bin4;
        for (int j = 0; j < 4; j++) bin4 += state[i + j];
        int val = bin4_to_dec(bin4);
        string res = dec_to_bin4(INV_S_BOX[val]);
        for (int j = 0; j < 4; j++) state[i + j] = res[j];
    }
}

void permute(const char* input, char* output) {
    for (int i = 0; i < 16; i++)
        output[i] = input[P_BOX[i] - 1];
    output[16] = '\0';
}

void addRoundKey(char* state, const char* key) {
    for (int i = 0; i < 16; i++)
        state[i] = ((state[i] - '0') ^ (key[i] - '0')) ? '1' : '0';
}

string spn_encrypt(const char* plain, const char roundKeys[6][17]) {
    char state[17], temp[17];
    strcpy(state, plain);

    for (int r = 1; r < 4; r++) {
        addRoundKey(state, roundKeys[r]);
        subBytes(state);
        permute(state, temp);
        strcpy(state, temp);
    }

    addRoundKey(state, roundKeys[NR]);
    subBytes(state);
    addRoundKey(state, roundKeys[NR + 1]);
    return string(state);
}

string rand_plaintext() {
    string pt;
    for (int i = 0; i < 16; i++)
        pt += (rand() % 2) ? '1' : '0';
    return pt;
}

// 线性攻击
void linear_attack(const vector<pair<string, string>>& samples, const string& real_key8) {
    int count[256] = {0};

    for (auto& sam : samples) {
        string P = sam.first;
        string C = sam.second;

        for (int cand = 0; cand < 256; cand++) {
            char v4[17];
            strcpy(v4, C.c_str());

            int k5_5_8 = (cand >> 4) & 0x0F;
            int k5_13_16 = cand & 0x0F;
            string s5_8 = dec_to_bin4(k5_5_8);
            string s13_16 = dec_to_bin4(k5_13_16);

            for (int i=0;i<4;i++) v4[4+i] ^= s5_8[i] ^ '0';
            for (int i=0;i<4;i++) v4[12+i] ^= s13_16[i] ^ '0';

            inv_subBytes(v4);

            int x5 = P[4] & 1;
            int x7 = P[6] & 1;
            int x8 = P[7] & 1;
            int u6 = v4[5] & 1;
            int u8 = v4[7] & 1;
            int u14= v4[13]&1;
            int u16= v4[15]&1;

            int eq = x5 ^ x7 ^ x8 ^ u6 ^ u8 ^ u14 ^ u16;
            if (eq == 0) count[cand]++;
        }
    }

    int best = 0, max_score = 0;
    for (int i=0;i<256;i++){
        int score = abs(count[i] - 4000);
        if(score > max_score){
            max_score = score;
            best = i;
        }
    }

    string got_key8 = dec_to_bin4((best>>4)&0xF) + dec_to_bin4(best&0xF);
    cout << "\n===== 攻击结果 =====" << endl;
    cout << "正确8位密钥: " << real_key8 << endl;
    cout << "攻击得到密钥: " << got_key8 << endl;
    cout << "计数值: " << count[best] << "/8000" << endl;
    cout << "攻击结果: " << (got_key8 == real_key8 ? "成功" : "失败") << endl;
}

int main() {
    srand(time(0));
    const char masterKey[33] = "00110100101011011001110001101111";
    char roundKeys[6][17];

    for (int r=1;r<=5;r++){
        int st = 4*(r-1);
        for(int j=0;j<16;j++) roundKeys[r][j] = masterKey[st+j];
        roundKeys[r][16]=0;
    }

    string real_key8;
    for(int i=4;i<8;i++) real_key8 += roundKeys[5][i];
    for(int i=12;i<16;i++) real_key8 += roundKeys[5][i];

    cout << "===== SPN线性密码分析 =====" << endl;
    cout << "目标：第5轮8位子密钥" << endl;
   

   
    ofstream fout("My_data.md");
    vector<pair<string,string>> samples;

    for(int i=0;i<SAMPLE_CNT;i++){
        string pt = rand_plaintext();
        string ct = spn_encrypt(pt.c_str(), roundKeys);
        samples.emplace_back(pt,ct);
        fout << pt << " " << ct << endl; // 一行一对，空格分隔
    }
    fout.close();
    

    // 执行攻击
    linear_attack(samples, real_key8);

    return 0;
}