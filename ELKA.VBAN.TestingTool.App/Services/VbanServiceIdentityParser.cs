using System.Buffers.Binary;
using System.Text;

using ELKA.VBAN.TestingTool.App.Models;

namespace ELKA.VBAN.TestingTool.App.Services;

internal static class VbanServiceIdentityParser
{
    private const int Ping0Size = 676;

    public static VbanDeviceIdentity? TryParse(ReadOnlySpan<byte> vbanPacket, string sourceIp, DateTimeOffset observedAt)
    {
        if (vbanPacket.Length < 28 + Ping0Size) return null;
        if ((vbanPacket[4] & 0xE0) != 0x60) return null;

        byte serviceType = vbanPacket[6];
        byte serviceFunction = vbanPacket[5];
        if (serviceType != 0 || (serviceFunction & 0x7F) != 0 || (serviceFunction & 0x80) == 0) return null;

        ReadOnlySpan<byte> data = vbanPacket.Slice(28, Ping0Size);
        uint bitType = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(0, 4));
        uint features = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(4, 4));
        int preferredRate = ReadRate(data.Slice(12, 4));
        int minimumRate = ReadRate(data.Slice(16, 4));
        int maximumRate = ReadRate(data.Slice(20, 4));
        string version = string.Join('.', data.Slice(28, 4).ToArray());

        return new VbanDeviceIdentity(
            sourceIp,
            "IPv4",
            ReadAscii(data.Slice(356, 64)),
            ReadAscii(data.Slice(164, 64)),
            ReadAscii(data.Slice(228, 64)),
            ReadAscii(data.Slice(292, 64)),
            version,
            ReadAscii(data.Slice(48, 8)),
            ReadUtf8(data.Slice(420, 128)),
            ReadUtf8(data.Slice(548, 128)),
            DescribeDeviceType(bitType),
            DescribeFeatures(features),
            preferredRate,
            minimumRate,
            maximumRate,
            ReadAscii(data.Slice(128, 32)),
            BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(160, 2)),
            observedAt);
    }

    private static int ReadRate(ReadOnlySpan<byte> bytes)
    {
        uint value = BinaryPrimitives.ReadUInt32LittleEndian(bytes);
        return value <= int.MaxValue ? (int)value : 0;
    }

    private static string ReadAscii(ReadOnlySpan<byte> bytes) => ReadTerminated(bytes, Encoding.ASCII);
    private static string ReadUtf8(ReadOnlySpan<byte> bytes) => ReadTerminated(bytes, Encoding.UTF8);

    private static string ReadTerminated(ReadOnlySpan<byte> bytes, Encoding encoding)
    {
        int terminator = bytes.IndexOf((byte)0);
        ReadOnlySpan<byte> value = bytes[..(terminator < 0 ? bytes.Length : terminator)];
        return encoding.GetString(value).Trim();
    }

    private static string DescribeDeviceType(uint value)
    {
        var labels = new List<string>();
        AddFlag(labels, value, 0x00000001, "Receptor");
        AddFlag(labels, value, 0x00000002, "Transmitter");
        AddFlag(labels, value, 0x00000004, "Multi-stream receptor");
        AddFlag(labels, value, 0x00000008, "Multi-stream transmitter");
        AddFlag(labels, value, 0x00000010, "Virtual device");
        AddFlag(labels, value, 0x00000020, "Virtual mixer");
        AddFlag(labels, value, 0x00000040, "Matrix");
        AddFlag(labels, value, 0x00000080, "DAW");
        AddFlag(labels, value, 0x01000000, "VBAN server");
        return labels.Count == 0 ? "Not reported" : string.Join(" · ", labels);
    }

    private static string DescribeFeatures(uint value)
    {
        var labels = new List<string>();
        AddFlag(labels, value, 0x00000001, "Audio");
        AddFlag(labels, value, 0x00000002, "AoIP");
        AddFlag(labels, value, 0x00000004, "VoIP");
        AddFlag(labels, value, 0x00000100, "Serial");
        if ((value & 0x00000300) == 0x00000300) labels.Add("MIDI");
        AddFlag(labels, value, 0x00001000, "Frame");
        AddFlag(labels, value, 0x00010000, "Text");
        return labels.Count == 0 ? "Not reported" : string.Join(" · ", labels.Distinct());
    }

    private static void AddFlag(List<string> labels, uint value, uint flag, string label)
    {
        if ((value & flag) == flag) labels.Add(label);
    }
}
