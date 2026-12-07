using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json.Nodes;

namespace PlutoxShell.Core;

/// <summary>CPU / 内存 / 磁盘 / 内网 IP / 公网 IP 采样。</summary>
public sealed class SystemStats : IDisposable
{
    private readonly object _lock = new();
    private ulong _lastIdle;
    private ulong _lastKernel;
    private ulong _lastUser;
    private string _publicIp = "";
    private volatile bool _started;
    private CancellationTokenSource? _cts;

    [StructLayout(LayoutKind.Sequential)]
    private struct FileTime
    {
        public uint Low;
        public uint High;

        public ulong Value => ((ulong)High << 32) | Low;
    }

    [StructLayout(LayoutKind.Sequential)]
    private sealed class MemoryStatusEx
    {
        public uint Length = (uint)Marshal.SizeOf(typeof(MemoryStatusEx));
        public uint MemoryLoad;
        public ulong TotalPhys;
        public ulong AvailPhys;
        public ulong TotalPageFile;
        public ulong AvailPageFile;
        public ulong TotalVirtual;
        public ulong AvailVirtual;
        public ulong AvailExtendedVirtual;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetSystemTimes(out FileTime idle, out FileTime kernel, out FileTime user);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GlobalMemoryStatusEx([In, Out] MemoryStatusEx buffer);

    public void Start()
    {
        if (_started)
        {
            return;
        }
        _started = true;
        _cts = new CancellationTokenSource();
        _ = Task.Run(() => PublicIpLoopAsync(_cts.Token));
        SampleCpu(); // 建立基线，避免第一次采样为 0 或异常值
    }

    private async Task PublicIpLoopAsync(CancellationToken token)
    {
        using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(6) };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("xkstyx/1.0");
        while (!token.IsCancellationRequested)
        {
            foreach (var url in new[] { "https://api.ip.sb/ip", "https://ifconfig.me/ip" })
            {
                try
                {
                    var text = (await client.GetStringAsync(url, token)).Trim();
                    if (IPAddress.TryParse(text, out var address))
                    {
                        _publicIp = address.ToString();
                        break;
                    }
                }
                catch (Exception)
                {
                    // 网络不可用时保持上一次的值
                }
            }
            try
            {
                await Task.Delay(TimeSpan.FromMinutes(5), token);
            }
            catch (TaskCanceledException)
            {
                return;
            }
        }
    }

    private int SampleCpu()
    {
        lock (_lock)
        {
            if (!GetSystemTimes(out var idle, out var kernel, out var user))
            {
                return 0;
            }
            var idleValue = idle.Value;
            var kernelValue = kernel.Value;
            var userValue = user.Value;

            if (_lastKernel == 0 && _lastUser == 0)
            {
                _lastIdle = idleValue;
                _lastKernel = kernelValue;
                _lastUser = userValue;
                return 0;
            }

            var idleDelta = idleValue - _lastIdle;
            var totalDelta = (kernelValue - _lastKernel) + (userValue - _lastUser);
            _lastIdle = idleValue;
            _lastKernel = kernelValue;
            _lastUser = userValue;

            if (totalDelta == 0)
            {
                return 0;
            }
            var busy = totalDelta > idleDelta ? totalDelta - idleDelta : 0;
            var percent = (int)Math.Round(busy * 100.0 / totalDelta);
            return Math.Clamp(percent, 0, 100);
        }
    }

    public JsonObject Sample()
    {
        var cpu = SampleCpu();
        var memory = new MemoryStatusEx();
        var memPercent = 0;
        double totalGb = 0;
        double usedGb = 0;
        if (GlobalMemoryStatusEx(memory) && memory.TotalPhys > 0)
        {
            memPercent = (int)memory.MemoryLoad;
            totalGb = Math.Round(memory.TotalPhys / 1024.0 / 1024.0 / 1024.0, 1);
            usedGb = Math.Round((memory.TotalPhys - memory.AvailPhys) / 1024.0 / 1024.0 / 1024.0, 1);
        }

        return new JsonObject
        {
            ["cpu"] = cpu,
            ["mem"] = memPercent,
            ["totalGb"] = totalGb,
            ["usedGb"] = usedGb,
            ["ip"] = LocalIp(),
            ["publicIp"] = _publicIp,
        };
    }

    public static string LocalIp()
    {
        try
        {
            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            socket.Connect("8.8.8.8", 80);
            return (socket.LocalEndPoint as IPEndPoint)?.Address.ToString() ?? "";
        }
        catch (SocketException)
        {
            try
            {
                var host = Dns.GetHostAddresses(Dns.GetHostName())
                    .FirstOrDefault(address => address.AddressFamily == AddressFamily.InterNetwork);
                return host?.ToString() ?? "";
            }
            catch (Exception)
            {
                return "";
            }
        }
    }

    public void Dispose()
    {
        _cts?.Cancel();
        _cts?.Dispose();
    }

    /// <summary>把外部命令输出的字节解码为文本（优先 UTF-8，失败回退 GBK）。</summary>
    public static string DecodeOutput(byte[] data)
    {
        try
        {
            var utf8 = new UTF8Encoding(false, true).GetString(data);
            return utf8;
        }
        catch (DecoderFallbackException)
        {
            try
            {
                Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
                return Encoding.GetEncoding(936).GetString(data);
            }
            catch (Exception)
            {
                return Encoding.UTF8.GetString(data);
            }
        }
    }

    public static bool ProcessExists(string name)
    {
        try
        {
            return Process.GetProcessesByName(name).Length > 0;
        }
        catch (Exception)
        {
            return false;
        }
    }
}
