#include "bifid.h"
#include <vector>
const QString BIFID_ALPHABET ="ABCDEFGHIKLMNOPQRSTUVWXYZ";

QString encodeBytesToLetters(const QByteArray& data)
{
    QString result;

    for (unsigned char byte : data)
    {
        int first = byte / 25;
        int second = byte % 25;

        result.append(BIFID_ALPHABET[first]);
        result.append(BIFID_ALPHABET[second]);
    }

    return result;
}

bool decodeLettersToBytes(const QString& letters,QByteArray& result)
{
    if (letters.length() % 2 != 0)
    {
        return false;
    }

    result.clear();

    for (int i = 0; i < letters.length(); i += 2)
    {
        int first = BIFID_ALPHABET.indexOf(letters[i]);
        int second = BIFID_ALPHABET.indexOf(letters[i + 1]);

        if (first == -1 || second == -1)
        {
            return false;
        }

        int byte = first * 25 + second;

        if (byte > 255)
        {
            return false;
        }

        result.append(static_cast<char>(byte));
    }

    return true;
}

QString encryptBifid(const QString& letters)
{
    QString result;

    const int period = 5;

    std::vector<int> rows;
    std::vector<int> cols;

	for (QChar letter : letters)
	{
		int index = BIFID_ALPHABET.indexOf(letter);
		if (index == -1)
		{
            return "";
		}
		int row = index / 5;
		int col = index % 5;
		rows.push_back(row);
		cols.push_back(col);
	}

    for (int start = 0; start < letters.length(); start += period)
    {
        int blockLength = period;

        if (start + blockLength > letters.length())
        {
            blockLength = letters.length() - start;
        }

        std::vector<int> mixedCoordinates;

        for (int i = 0; i < blockLength; i++)
        {
            mixedCoordinates.push_back(rows[start + i]);
        }

        for (int i = 0; i < blockLength; i++)
        {
            mixedCoordinates.push_back(cols[start + i]);
        }

        for (int i = 0; i < mixedCoordinates.size(); i += 2)
        {
            int row = mixedCoordinates[i];
            int col = mixedCoordinates[i + 1];

            int index = row * 5 + col;

            result.append(BIFID_ALPHABET[index]);
        }
    }

    return result;
}

QString decryptBifid(const QString& letters)
{
    QString result;

    const int period = 5;

    for (int start = 0; start < letters.length(); start += period)
    {
        int blockLength = period;

        if (start + blockLength > letters.length())
        {
            blockLength = letters.length() - start;
        }

        std::vector<int> coordinates;

        for (int i = 0; i < blockLength; i++)
        {
            int index = BIFID_ALPHABET.indexOf(letters[start + i]);

            if (index == -1)
            {
                return "";
            }

            int row = index / 5;
            int col = index % 5;

            coordinates.push_back(row);
            coordinates.push_back(col);
        }

        for (int i = 0; i < blockLength; i++)
        {
            int row = coordinates[i];
            int col = coordinates[i + blockLength];

            int index = row * 5 + col;

            result.append(BIFID_ALPHABET[index]);
        }
    }

    return result;
}