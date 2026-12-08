#include "sha1.h"
#include <cstdint>

//rotacija 32-bitne vrednosti ulevo
static uint32_t rotateLeft(uint32_t value, int bits)
{
	return (value << bits) | (value >> (32 - bits));
}

QByteArray computeSha1(const QByteArray& data)
{
	// Inicijalne vrednosti hash registara
	uint32_t h0 = 0x67452301;
	uint32_t h1 = 0xEFCDAB89;
	uint32_t h2 = 0x98BADCFE;
	uint32_t h3 = 0x10325476;
	uint32_t h4 = 0xC3D2E1F0;

	//dopunjavanje poruke
	QByteArray paddedData = data;

	//originalna duzina poruke u bitovima
	uint64_t originalBitLength = static_cast<uint64_t>(data.size()) * 8;

	//dodavanje jednog bita 1
	paddedData.append(static_cast<char>(0x80));

	//dodavanje nula dok duzina poruke ne bude 448 mod 512
	while ((paddedData.size() * 8) % 512 != 448)
	{
		paddedData.append(static_cast<char>(0x00));
	}

	//dodavanje originalne duzine poruke u bitovima kao 64-bitni big-endian broj
	for (int i = 7;i >= 0;--i)
	{
		paddedData.append(static_cast<char>((originalBitLength >> (i * 8)) & 0xFF));
	}

	// Obrada poruke u blokovima od 512 bita (64 bajta)
	// qsizetype cuva velicine i indekse, i koristi se u Qt-u za kompatibilnost sa 32-bitnim i 64-bitnim sistemima
	for (qsizetype i = 0; i < paddedData.size(); i += 64)
	{
		uint32_t w[80];

		//prvih 16 reci formiramo iz bloka
		for (int j = 0;j < 16;++j)
		{
			qsizetype pos = i + j * 4;

			w[j] = (static_cast<uint32_t>(static_cast<unsigned char>(paddedData[pos])) << 24) |
				(static_cast<uint32_t>(static_cast<unsigned char>(paddedData[pos + 1])) << 16) |
				(static_cast<uint32_t>(static_cast<unsigned char>(paddedData[pos + 2])) << 8) |
				(static_cast<uint32_t>(static_cast<unsigned char>(paddedData[pos + 3])));
		}

		//preostalih 64 reci dobijamo pomocu XOR i rotacija
		for (int j = 16;j < 80;++j)
		{
			w[j] = rotateLeft(w[j - 3] ^ w[j - 8] ^ w[j - 14] ^ w[j - 16], 1);
		}

		//inicijalizacija radnih registara
		uint32_t a = h0;
		uint32_t b = h1;
		uint32_t c = h2;
		uint32_t d = h3;
		uint32_t e = h4;

		//glavna petlja
		for (int j = 0;j < 80;j++)
		{
			uint32_t f, k;

			//prvih 20 iteracija
			if (j < 20)
			{
				f = (b & c) | ((~b) & d);
				k = 0x5A827999;
			}

			//iteracije od 20 do 39
			else if (j < 40)
			{
				f = b ^ c ^ d;
				k = 0x6ED9EBA1;
			}
			//iteracije od 40 do 59
			else if (j < 60)
			{
				f = (b & c) | (b & d) | (c & d);
				k = 0x8F1BBCDC;
			}
			//iteracije od 60 do 79
			else
			{
				f = b ^ c ^ d;
				k = 0xCA62C1D6;
			}

			uint32_t temp = rotateLeft(a, 5) + f + e + k + w[j];

			//azuriranje radnih registara
			e = d;
			d = c;
			c = rotateLeft(b, 30);
			b = a;
			a = temp;
		}

		//dodavanje rezultata iz ove iteracije u heš registre
		h0 += a;
		h1 += b;
		h2 += c;
		h3 += d;
		h4 += e;
	}

	//formiranje konacnog heš rezultata kao 20 bajtova
	uint32_t hash[5] = { h0, h1, h2, h3, h4 };
	QByteArray result(20, Qt::Uninitialized);

	for(int i=0;i<5;++i)
	{
		result[i * 4] = static_cast<char>((hash[i] >> 24) & 0xFF);
		result[i * 4 + 1] = static_cast<char>((hash[i] >> 16) & 0xFF);
		result[i * 4 + 2] = static_cast<char>((hash[i] >> 8) & 0xFF);
		result[i * 4 + 3] = static_cast<char>(hash[i] & 0xFF);
	}
	
	return result;
}