using System;
using System.ComponentModel;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace SSHDesk
{
    internal static partial class Listeners
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct ServiceStatus
        {
            public uint Type, State, Controls, ExitCode, ServiceExitCode, CheckPoint, WaitHint, Pid, Flags;
        }
        [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
        private static extern IntPtr OpenSCManager(string server, string database, int access);
        [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
        private static extern IntPtr OpenService(IntPtr manager, string name, int access);
        [DllImport("advapi32.dll", SetLastError=true)]
        private static extern bool QueryServiceStatusEx(IntPtr service, int level, out ServiceStatus state, int size, out int needed);
        [DllImport("advapi32.dll")]
        private static extern bool CloseServiceHandle(IntPtr handle);
        [DllImport("iphlpapi.dll")]
        private static extern int GetExtendedTcpTable(IntPtr table, ref int bytes, bool sort, int family, int category, int reserved);

        internal static uint ServerProcess(string name="sshd")
        {
            IntPtr manager = OpenSCManager(null,null,1);
            if (manager == IntPtr.Zero) throw new Win32Exception();
            try
            {
                IntPtr service = OpenService(manager,name,4);
                if (service == IntPtr.Zero) throw new Win32Exception();
                try
                {
                    ServiceStatus status;
                    int needed;
                    if (!QueryServiceStatusEx(service,0,out status,Marshal.SizeOf(typeof(ServiceStatus)),out needed))
                        throw new Win32Exception();
                    return status.Pid;
                }
                finally { CloseServiceHandle(service); }
            }
            finally { CloseServiceHandle(manager); }
        }

        // Read the two OWNER_PID_LISTENER tables without sending packets or attempting login.
        public static List<IPEndPoint> Read()
        {
            var endpoints = new List<IPEndPoint>();
            uint pid = ServerProcess();
            if (pid == 0) return endpoints;
            Add(endpoints, pid, false);
            if (Socket.OSSupportsIPv6) Add(endpoints, pid, true);
            return endpoints;
        }
        private static void Add(List<IPEndPoint> endpoints, uint pid, bool v6)
        {
            int size = 0, family = v6 ? 23 : 2;
            for (int attempt = 0; attempt < 5; ++attempt)
            {
                IntPtr table = size == 0 ? IntPtr.Zero : Marshal.AllocHGlobal(size);
                try
                {
                    int result = GetExtendedTcpTable(table, ref size, false, family, 3, 0);
                    if (result == 122) continue;
                    if (result != 0) throw new Win32Exception(result);
                    if (table == IntPtr.Zero) return;
                    int count = Marshal.ReadInt32(table);
                    int stride = v6 ? 56 : 24;
                    if (count < 0 || count > (size - 4) / stride) throw new InvalidOperationException("TCP listener data from Windows was invalid.");
                    for (int i=0; i<count; i++)
                    {
                        var row = IntPtr.Add(table,4+i*stride);
                        if ((uint)Marshal.ReadInt32(row,v6 ? 52 : 20) != pid) continue;
                        byte[] bytes = new byte[v6 ? 16 : 4];
                        Marshal.Copy(IntPtr.Add(row,v6 ? 0 : 4),bytes,0,bytes.Length);
                        var address = v6 ? new IPAddress(bytes,(uint)Marshal.ReadInt32(row,16)) : new IPAddress(bytes);
                        int k = v6 ? 20 : 8;
                        endpoints.Add(new IPEndPoint(address,Marshal.ReadByte(row,k)*256 + Marshal.ReadByte(row,k+1)));
                    }
                    return;
                }
                finally { if (table != IntPtr.Zero) Marshal.FreeHGlobal(table); }
            }
            throw new InvalidOperationException("Could not read the SSH listening addresses.");
        }

        private static int Rank(IPAddress a)
        {
            if (IPAddress.IsLoopback(a)) return a.AddressFamily == AddressFamily.InterNetwork ? 4 : 5;
            if (a.AddressFamily != AddressFamily.InterNetwork) return 3;
            byte[] x = a.GetAddressBytes();
            if (x[0] == 192 && x[1] == 168) return 0;
            if (x[0] == 10 || (x[0] == 172 && x[1] >= 16 && x[1] <= 31)) return 1;
            return 2;
        }
        public static string[] Targets(IEnumerable<IPEndPoint> endpoints)
        {
            var addresses = new HashSet<IPAddress>(endpoints.Select(e => e.Address));
            bool ipv4 = addresses.Remove(IPAddress.Any);
            bool ipv6 = addresses.Remove(IPAddress.IPv6Any);
            if (ipv4 || ipv6)
            {
                if (ipv4) addresses.Add(IPAddress.Loopback);
                if (ipv6) addresses.Add(IPAddress.IPv6Loopback);
                foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (nic.OperationalStatus != OperationalStatus.Up || nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    try
                    {
                        foreach (var item in nic.GetIPProperties().UnicastAddresses)
                        {
                            IPAddress a = item.Address;
                            if (a.AddressFamily == AddressFamily.InterNetwork && ipv4 && !a.ToString().StartsWith("169.254.")) addresses.Add(a);
                            if (a.AddressFamily == AddressFamily.InterNetworkV6 && ipv6 && !a.IsIPv6LinkLocal) addresses.Add(a);
                        }
                    }
                    catch (NetworkInformationException) { }
                }
            }
            return addresses.OrderBy(Rank).ThenBy(a => a.ToString()).Select(a => a.ToString()).ToArray();
        }
    }

    internal static class Firewall
    {
        private const string Name = "SSH Desk - Private LAN (TCP)";
        private const string Tag = "SSH Desk / OpenSSH / LocalSubnet / v1";
        private static dynamic Create(string progId)
        {
            return Activator.CreateInstance(Type.GetTypeFromProgID(progId, true));
        }

        public static int Read(string program)
        {
            dynamic policy = Create("HNetCfg.FwPolicy2");
            dynamic rule;
            try { rule = policy.Rules.Item(Name); }
            catch (Exception e)
            {
                if (e.HResult == unchecked((int)0x80070002) || e.HResult == unchecked((int)0x80070490)) return 0;
                throw;
            }
            if (rule == null) return 0;
            if ((string)rule.Description != Tag || (int)rule.Protocol != 6 || (int)rule.Profiles != 2 ||
                (int)rule.Direction != 1 || (int)rule.Action != 1 || !(bool)rule.Enabled ||
                !string.Equals((string)rule.ApplicationName,program,StringComparison.OrdinalIgnoreCase) ||
                !string.Equals((string)rule.RemoteAddresses,"LocalSubnet",StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("A firewall rule with this name has different settings. Review the SSH Desk rule in Windows Firewall.");
            return Input.Port((string)rule.LocalPorts);
        }

        public static void Set(string program, int port)
        {
            int current = Read(program);
            if (current == port) return;
            dynamic policy = Create("HNetCfg.FwPolicy2");
            if (port == 0) { policy.Rules.Remove(Name); return; }
            if (current > 0)
            {
                dynamic rule = policy.Rules.Item(Name);
                rule.LocalPorts = port.ToString(System.Globalization.CultureInfo.InvariantCulture);
                return;
            }
            dynamic entry = Create("HNetCfg.FWRule");
            entry.Name = Name;
            entry.Description = Tag;
            entry.ApplicationName = program;
            entry.Protocol = 6;
            entry.LocalPorts = port.ToString(System.Globalization.CultureInfo.InvariantCulture);
            entry.Direction = 1;
            entry.Profiles = 2;
            entry.RemoteAddresses = "LocalSubnet";
            entry.Action = 1;
            entry.Enabled = true;
            policy.Rules.Add(entry);
        }
    }
}
