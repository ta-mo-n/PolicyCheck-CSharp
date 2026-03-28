using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using static PolicyCheck_CSharp.PolicyStruct;

namespace PolicyCheck_CSharp
{
    public static class RegistryPolParser
    {
        public static List<GPRegistryPolicy> ReadPolFile(string path)
        {
            if (!File.Exists(path))
            {
                throw new FileNotFoundException($"File not found: {path}");
            }
            List<GPRegistryPolicy> policies = new List<GPRegistryPolicy>();
            byte[] data = File.ReadAllBytes(path);
            int index = 0;

            string signature = Encoding.ASCII.GetString(data, 0, 4);
            if (signature != "PReg") throw new Exception($"Invalid header in {path}");
            index += 4;

            int version = BitConverter.ToInt32(data, index);
            if (version != 1) throw new Exception($"Invalid version in {path}");
            index += 4;

            while (index < data.Length - 2)
            {
                if (data[index] != 0x5B || data[index + 1] != 0x00) break; // '[' UTF-16LE
                index += 2;

                // キー名
                string keyName = ReadUnicodeStringUntil(data, ref index, ';');
                string valueName = ReadUnicodeStringUntil(data, ref index, ';');

                int valueType = BitConverter.ToInt32(data, index);
                index += 4;
                if (data[index] != 0x3B || data[index + 1] != 0x00) throw new Exception("Expected ; after type");
                index += 2;

                int valueLength = BitConverter.ToInt32(data, index);
                index += 4;
                if (data[index] != 0x3B || data[index + 1] != 0x00) throw new Exception("Expected ; after length");
                index += 2;

                object value = null;

                if (valueLength > 0)
                {
                    switch ((RegType)valueType)
                    {
                        case RegType.REG_SZ:
                        case RegType.REG_EXPAND_SZ:
                            value = Encoding.Unicode.GetString(data, index, valueLength - 2); // null terminator除外
                            index += valueLength;
                            break;
                        case RegType.REG_MULTI_SZ:
                            value = Encoding.Unicode.GetString(data, index, valueLength - 2);
                            index += valueLength;
                            break;
                        case RegType.REG_BINARY:
                            byte[] bytes = new byte[valueLength];
                            Array.Copy(data, index, bytes, 0, valueLength);
                            value = bytes;
                            index += valueLength;
                            break;
                        case RegType.REG_DWORD:
                            value = BitConverter.ToInt32(data, index);
                            index += 4;
                            break;
                        case RegType.REG_QWORD:
                            value = BitConverter.ToInt64(data, index);
                            index += 8;
                            break;
                    }
                }

                if (data[index] != 0x5D || data[index + 1] != 0x00) throw new Exception("Expected ] at end");
                index += 2;

                policies.Add(new GPRegistryPolicy(keyName, valueName, (RegType)valueType, valueLength, value));
            }

            return policies;
        }

        private static string ReadUnicodeStringUntil(byte[] data, ref int index, char delimiter)
        {
            int start = index;
            for (; index < data.Length - 1; index += 2)
            {
                if (data[index] == delimiter && data[index + 1] == 0x00)
                    break;
            }
            string result = Encoding.Unicode.GetString(data, start, index - start);
            index += 2; 
            return result.TrimEnd('\0');
        }
    }
}
