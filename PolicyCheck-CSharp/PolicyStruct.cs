using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace PolicyCheck_CSharp
{
    public static class PolicyStruct
    {
        public enum RegType
        {
            REG_NONE = 0,
            REG_SZ = 1,
            REG_EXPAND_SZ = 2,
            REG_BINARY = 3,
            REG_DWORD = 4,
            REG_MULTI_SZ = 7,
            REG_QWORD = 11
        }

        public class GPRegistryPolicy
        {
            public string KeyName { get; set; }
            public string ValueName { get; set; }
            public RegType ValueType { get; set; }
            public int ValueLength { get; set; }
            public object ValueData { get; set; }

            public GPRegistryPolicy() { }

            public GPRegistryPolicy(string keyName, string valueName, RegType valueType, int valueLength, object valueData)
            {
                KeyName = keyName;
                ValueName = valueName;
                ValueType = valueType;
                ValueLength = valueLength;
                ValueData = valueData;
            }
        }

    }
}
