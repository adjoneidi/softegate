// SoftEther VPN Source Code - Developer Edition Master Branch
// Cedar Communication Module
//
// SplitTunnelWin32.c
// Windows route manager, local Split-DNS proxy (127.0.0.1:53),
// async GeoIP CIDR downloader, and Win32 configuration dialog for vpncmgr.

#ifdef OS_WIN32

#include "SplitTunnel.h"

#include "Session.h"
#include "VLanWin32.h"
#include "WinUi.h"

#include "Mayaqua/FileIO.h"
#include "Mayaqua/Internat.h"
#include "Mayaqua/Kernel.h"
#include "Mayaqua/Memory.h"
#include "Mayaqua/Microsoft.h"
#include "Mayaqua/Network.h"
#include "Mayaqua/Object.h"
#include "Mayaqua/Str.h"
#include "Mayaqua/Tick64.h"

#include <urlmon.h>
#include <shellapi.h>
#include <commdlg.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#pragma comment(lib, "urlmon.lib")

#define ST_RELOAD_CHECK_INTERVAL_MS		2000ULL
#define ST_DOMAIN_REFRESH_INTERVAL_MS	60000ULL
#define ST_MAX_DYNAMIC_ROUTES			4096
#define ST_DNS_TIMEOUT_MS				2500

// Dynamic domain-resolved route tracking entry
typedef struct ST_DYNAMIC_IP4
{
	UINT HostIp;
	UINT64 ExpireTick;
	ROUTE_ENTRY Entry;
	bool Added;
} ST_DYNAMIC_IP4;

// Active per-session Split Tunnel runtime state (owned by vpnclient service)
typedef struct SPLIT_TUNNEL_STATE
{
	LOCK *Lock;
	volatile bool Halt;

	// Captured physical network info (before VPN hijacks default gateway)
	bool HasPhysicalGateway4;
	IP PhysicalGateway4;
	UINT PhysicalIfId4;
	UINT PhysicalMetric4;
	bool HasPhysicalDns4;
	IP PhysicalDns4;

	// Virtual adapter info
	UINT VlanIfId;
	wchar_t VlanAlias[256];
	bool HasVpnGateway4;
	IP VpnGateway4;
	UINT VpnMetric4;
	bool HasVpnDns4;
	IP VpnDns4;

	// Currently applied config & compiled rules
	SPLIT_TUNNEL_CONFIG *Config;
	SPLIT_TUNNEL_RULES *Rules;
	UINT64 LastConfigStamp;
	bool RulesApplied;
	bool IncludeModeActive;

	// Managed routes to clean up on disconnect or reload
	LIST *StaticRoutes;			// ROUTE_ENTRY* added for CIDRs & GeoIP & PhysicalDns
	ROUTE_ENTRY *PhysicalDnsRoute;
	LIST *DynamicRoutes;		// ST_DYNAMIC_IP4* added for resolved domains

	// Timers
	UINT64 NextReloadCheckTick;
	UINT64 NextDomainRefreshTick;

	// Local Split-DNS proxy
	SOCKET DnsListenSock;
	THREAD *DnsThread;
	volatile bool DnsHalt;
	bool DnsRedirected;

	// Background exact-domain resolver (non-blocking for packet loop)
	THREAD *ResolveThread;
	volatile bool ResolveRunning;
} SPLIT_TUNNEL_STATE;

// =====================================================================
// Helpers: adapter alias, netsh execution, DNS backup/restore
// =====================================================================

static bool StGetInterfaceAliasW(UINT if_index, wchar_t *out, UINT out_chars)
{
	NET_LUID luid;
	if (out == NULL || out_chars == 0 || if_index == 0)
	{
		return false;
	}
	out[0] = L'\0';
	Zero(&luid, sizeof(luid));
	if (ConvertInterfaceIndexToLuid((NET_IFINDEX)if_index, &luid) != NO_ERROR)
	{
		return false;
	}
	if (ConvertInterfaceLuidToAlias(&luid, out, (SIZE_T)out_chars) != NO_ERROR)
	{
		out[0] = L'\0';
		return false;
	}
	return (out[0] != L'\0');
}

static bool StRunHiddenCmdW(const wchar_t *cmd_line)
{
	STARTUPINFOW si;
	PROCESS_INFORMATION pi;
	wchar_t buf[1024];
	DWORD exit_code = 1;

	if (cmd_line == NULL || cmd_line[0] == L'\0')
	{
		return false;
	}
	UniStrCpy(buf, sizeof(buf), (wchar_t *)cmd_line);
	Zero(&si, sizeof(si));
	si.cb = sizeof(si);
	si.dwFlags = STARTF_USESHOWWINDOW;
	si.wShowWindow = SW_HIDE;
	Zero(&pi, sizeof(pi));

	if (!CreateProcessW(NULL, buf, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi))
	{
		return false;
	}
	WaitForSingleObject(pi.hProcess, 5000);
	GetExitCodeProcess(pi.hProcess, &exit_code);
	CloseHandle(pi.hThread);
	CloseHandle(pi.hProcess);
	return (exit_code == 0);
}

static bool StGetDnsBackupPathW(wchar_t *dst, UINT dst_size)
{
	wchar_t dir[SPLIT_TUNNEL_MAX_PATH_LEN];
	if (!SplitTunnelGetBaseDirW(dir, sizeof(dir)))
	{
		return false;
	}
	UniFormat(dst, dst_size, L"%s\\dns_backup.ini", dir);
	return true;
}

static void StRestoreDnsFromBackupIfPresent(void)
{
	wchar_t backup_path[SPLIT_TUNNEL_MAX_PATH_LEN];
	BUF *b;
	wchar_t alias[256];
	wchar_t cmd[512];

	if (!StGetDnsBackupPathW(backup_path, sizeof(backup_path)))
	{
		return;
	}
	b = ReadDumpW(backup_path);
	if (b == NULL)
	{
		return;
	}
	Zero(alias, sizeof(alias));
	if (b->Size > 0 && b->Size < sizeof(alias))
	{
		char utf8[512];
		Zero(utf8, sizeof(utf8));
		Copy(utf8, b->Buf, MIN(b->Size, sizeof(utf8) - 1));
		Utf8ToUni(alias, sizeof(alias), (BYTE *)utf8, StrLen(utf8));
		UniTrim(alias);
	}
	FreeBuf(b);

	if (alias[0] != L'\0')
	{
		UniFormat(cmd, sizeof(cmd), L"netsh interface ipv4 set dnsservers name=\"%s\" source=dhcp", alias);
		StRunHiddenCmdW(cmd);
		Win32FlushDnsCache();
	}
	DeleteFileW(backup_path);
}

static bool StRedirectAdapterDnsToLocal(const wchar_t *alias)
{
	wchar_t backup_path[SPLIT_TUNNEL_MAX_PATH_LEN];
	wchar_t cmd[512];
	char utf8[512];
	BUF *b;

	if (alias == NULL || alias[0] == L'\0')
	{
		return false;
	}
	// Save backup marker first so even after a crash we can restore DHCP DNS
	if (StGetDnsBackupPathW(backup_path, sizeof(backup_path)))
	{
		UniToUtf8((BYTE *)utf8, sizeof(utf8), (wchar_t *)alias);
		b = NewBuf();
		WriteBuf(b, utf8, StrLen(utf8));
		DumpBufW(b, backup_path);
		FreeBuf(b);
	}
	UniFormat(cmd, sizeof(cmd),
		L"netsh interface ipv4 set dnsservers name=\"%s\" source=static address=127.0.0.1 register=none validate=no",
		alias);
	if (StRunHiddenCmdW(cmd))
	{
		Win32FlushDnsCache();
		return true;
	}
	if (StGetDnsBackupPathW(backup_path, sizeof(backup_path)))
	{
		DeleteFileW(backup_path);
	}
	return false;
}

static void StRestoreAdapterDns(SPLIT_TUNNEL_STATE *st)
{
	if (st == NULL || !st->DnsRedirected)
	{
		return;
	}
	st->DnsRedirected = false;
	StRestoreDnsFromBackupIfPresent();
}

static bool StGetAdapterDns4(UINT if_index, IP *out_dns)
{
	ULONG size = 16384;
	IP_ADAPTER_ADDRESSES *addrs = NULL;
	DWORD ret;
	IP_ADAPTER_ADDRESSES *cur;
	bool found = false;

	if (out_dns == NULL || if_index == 0)
	{
		return false;
	}
	Zero(out_dns, sizeof(IP));

	addrs = (IP_ADAPTER_ADDRESSES *)ZeroMalloc(size);
	ret = GetAdaptersAddresses(AF_INET, GAA_FLAG_INCLUDE_PREFIX, NULL, addrs, &size);
	if (ret == ERROR_BUFFER_OVERFLOW)
	{
		Free(addrs);
		addrs = (IP_ADAPTER_ADDRESSES *)ZeroMalloc(size);
		ret = GetAdaptersAddresses(AF_INET, GAA_FLAG_INCLUDE_PREFIX, NULL, addrs, &size);
	}
	if (ret != NO_ERROR)
	{
		Free(addrs);
		return false;
	}

	for (cur = addrs; cur != NULL; cur = cur->Next)
	{
		if (cur->IfIndex == if_index)
		{
			IP_ADAPTER_DNS_SERVER_ADDRESS *dns = cur->FirstDnsServerAddress;
			while (dns != NULL)
			{
				if (dns->Address.lpSockaddr != NULL && dns->Address.lpSockaddr->sa_family == AF_INET)
				{
					struct sockaddr_in *sin = (struct sockaddr_in *)dns->Address.lpSockaddr;
					UCHAR *bytes = (UCHAR *)&sin->sin_addr.s_addr;
					// Ignore loopback (127.0.0.1) if already redirected
					if (bytes[0] != 127)
					{
						SetIP(out_dns, bytes[0], bytes[1], bytes[2], bytes[3]);
						found = true;
						break;
					}
				}
				dns = dns->Next;
			}
			break;
		}
	}

	Free(addrs);
	return found;
}

// =====================================================================
// Route Helpers (caller holds st->Lock)
// =====================================================================

static bool StMakeRoute4(UINT host_ip, UCHAR prefix, const IP *gw, UINT if_id, UINT metric, ROUTE_ENTRY *out)
{
	if (out == NULL || gw == NULL || if_id == 0 || prefix == 0)
	{
		return false;
	}
	Zero(out, sizeof(ROUTE_ENTRY));
	SplitTunnelUintToIp4(host_ip, &out->DestIP);
	SplitTunnelPrefixToMask4(prefix, &out->DestMask);
	Copy(&out->GatewayIP, gw, sizeof(IP));
	out->InterfaceID = if_id;
	out->Metric = metric;
	out->IfMetric = metric;
	return true;
}

static bool StAddStaticRouteEntry(SPLIT_TUNNEL_STATE *st, const ROUTE_ENTRY *entry)
{
	ROUTE_ENTRY *copy;
	bool already_exists = false;
	if (st == NULL || entry == NULL)
	{
		return false;
	}
	copy = Clone((void *)entry, sizeof(ROUTE_ENTRY));
	if (!AddRouteEntryEx(copy, &already_exists))
	{
		FreeRouteEntry(copy);
		return false;
	}
	if (already_exists)
	{
		// Do not delete routes we didn't own before
		FreeRouteEntry(copy);
		return true;
	}
	Add(st->StaticRoutes, copy);
	return true;
}

static void StClearStaticRoutes(SPLIT_TUNNEL_STATE *st)
{
	UINT i;
	if (st == NULL || st->StaticRoutes == NULL)
	{
		return;
	}
	for (i = 0; i < LIST_NUM(st->StaticRoutes); i++)
	{
		ROUTE_ENTRY *e = (ROUTE_ENTRY *)LIST_DATA(st->StaticRoutes, i);
		if (e != NULL)
		{
			DeleteRouteEntry(e);
			FreeRouteEntry(e);
		}
	}
	DeleteAll(st->StaticRoutes);
}

static void StClearDynamicRoutes(SPLIT_TUNNEL_STATE *st)
{
	UINT i;
	if (st == NULL || st->DynamicRoutes == NULL)
	{
		return;
	}
	for (i = 0; i < LIST_NUM(st->DynamicRoutes); i++)
	{
		ST_DYNAMIC_IP4 *d = (ST_DYNAMIC_IP4 *)LIST_DATA(st->DynamicRoutes, i);
		if (d != NULL)
		{
			if (d->Added)
			{
				DeleteRouteEntry(&d->Entry);
			}
			Free(d);
		}
	}
	DeleteAll(st->DynamicRoutes);
}

static bool StGetTargetGateway4(SPLIT_TUNNEL_STATE *st, IP *out_gw, UINT *out_if_id, UINT *out_metric)
{
	if (st == NULL || st->Config == NULL)
	{
		return false;
	}
	if (st->Config->Mode == SPLIT_TUNNEL_MODE_INCLUDE)
	{
		if (!st->HasVpnGateway4 || st->VlanIfId == 0)
		{
			return false;
		}
		Copy(out_gw, &st->VpnGateway4, sizeof(IP));
		*out_if_id = st->VlanIfId;
		*out_metric = st->VpnMetric4;
		return true;
	}
	else
	{
		if (!st->HasPhysicalGateway4 || st->PhysicalIfId4 == 0)
		{
			return false;
		}
		Copy(out_gw, &st->PhysicalGateway4, sizeof(IP));
		*out_if_id = st->PhysicalIfId4;
		*out_metric = st->PhysicalMetric4;
		return true;
	}
}

static void StAddDynamicIp4(SPLIT_TUNNEL_STATE *st, UINT host_ip, UINT ttl_sec)
{
	IP gw;
	UINT if_id = 0, metric = 0;
	UINT i;
	UINT64 now = Tick64();
	UINT64 life_ms;
	ROUTE_ENTRY e;
	bool already_exists = false;
	ST_DYNAMIC_IP4 *dyn;

	if (st == NULL || host_ip == 0)
	{
		return;
	}
	// Never route loopback or unspecified
	if (((host_ip >> 24) & 0xFF) == 127 || ((host_ip >> 24) & 0xFF) == 0)
	{
		return;
	}
	if (ttl_sec < 120)
	{
		ttl_sec = 120;
	}
	if (ttl_sec > 3600)
	{
		ttl_sec = 3600;
	}
	life_ms = (UINT64)ttl_sec * 1000ULL;

	Lock(st->Lock);
	{
		if (!StGetTargetGateway4(st, &gw, &if_id, &metric))
		{
			Unlock(st->Lock);
			return;
		}

		// Refresh expiry if already present
		for (i = 0; i < LIST_NUM(st->DynamicRoutes); i++)
		{
			ST_DYNAMIC_IP4 *d = (ST_DYNAMIC_IP4 *)LIST_DATA(st->DynamicRoutes, i);
			if (d != NULL && d->HostIp == host_ip)
			{
				d->ExpireTick = now + life_ms;
				Unlock(st->Lock);
				return;
			}
		}

		if (LIST_NUM(st->DynamicRoutes) >= ST_MAX_DYNAMIC_ROUTES)
		{
			Unlock(st->Lock);
			return;
		}

		if (!StMakeRoute4(host_ip, 32, &gw, if_id, metric, &e))
		{
			Unlock(st->Lock);
			return;
		}

		dyn = ZeroMalloc(sizeof(ST_DYNAMIC_IP4));
		dyn->HostIp = host_ip;
		dyn->ExpireTick = now + life_ms;
		Copy(&dyn->Entry, &e, sizeof(ROUTE_ENTRY));
		if (AddRouteEntryEx(&dyn->Entry, &already_exists))
		{
			dyn->Added = !already_exists;
			Add(st->DynamicRoutes, dyn);
		}
		else
		{
			Free(dyn);
		}
	}
	Unlock(st->Lock);
}

static void StResolveExactDomains(SPLIT_TUNNEL_STATE *st)
{
	SPLIT_TUNNEL_DOMAIN *domains = NULL;
	UINT num_domains = 0;
	UINT i;

	if (st == NULL)
	{
		return;
	}

	// Copy domain names under lock so network resolution doesn't block lock
	Lock(st->Lock);
	{
		if (st->Config == NULL || !st->Config->Enabled || !st->Config->ResolveDomainsOnConnect ||
			st->Rules == NULL || st->Rules->NumDomains == 0)
		{
			Unlock(st->Lock);
			return;
		}
		num_domains = st->Rules->NumDomains;
		domains = Malloc(sizeof(SPLIT_TUNNEL_DOMAIN) * num_domains);
		Copy(domains, st->Rules->Domains, sizeof(SPLIT_TUNNEL_DOMAIN) * num_domains);
	}
	Unlock(st->Lock);

	for (i = 0; i < num_domains && !st->Halt; i++)
	{
		struct addrinfo hints, *res = NULL, *cur;
		if (domains[i].Pattern[0] == '\0')
		{
			continue;
		}
		Zero(&hints, sizeof(hints));
		hints.ai_family = AF_INET;
		hints.ai_socktype = SOCK_STREAM;
		if (getaddrinfo(domains[i].Pattern, NULL, &hints, &res) == 0 && res != NULL)
		{
			for (cur = res; cur != NULL; cur = cur->ai_next)
			{
				if (cur->ai_family == AF_INET && cur->ai_addr != NULL)
				{
					struct sockaddr_in *sin = (struct sockaddr_in *)cur->ai_addr;
					UCHAR *b = (UCHAR *)&sin->sin_addr.s_addr;
					UINT host_ip = ((UINT)b[0] << 24) | ((UINT)b[1] << 16) | ((UINT)b[2] << 8) | (UINT)b[3];
					StAddDynamicIp4(st, host_ip, 300);
				}
			}
			freeaddrinfo(res);
		}
	}

	Free(domains);
}

static void StResolveThreadProc(THREAD *thread, void *param)
{
	SPLIT_TUNNEL_STATE *st = (SPLIT_TUNNEL_STATE *)param;
	(void)thread;
	if (st != NULL && !st->Halt)
	{
		StResolveExactDomains(st);
	}
	if (st != NULL)
	{
		st->ResolveRunning = false;
	}
}

static void StTriggerDomainResolveAsync(SPLIT_TUNNEL_STATE *st)
{
	if (st == NULL || st->Halt || st->ResolveRunning)
	{
		return;
	}
	if (st->ResolveThread != NULL)
	{
		WaitThread(st->ResolveThread, 100);
		ReleaseThread(st->ResolveThread);
		st->ResolveThread = NULL;
	}
	st->ResolveRunning = true;
	st->ResolveThread = NewThread(StResolveThreadProc, st);
	if (st->ResolveThread == NULL)
	{
		st->ResolveRunning = false;
	}
}

// =====================================================================
// Local Split-DNS Proxy (UDP 127.0.0.1:53)
// =====================================================================

static bool StParseDnsQueryName(const UCHAR *pkt, UINT pkt_len, UINT *out_qname_end, char *out_name, UINT out_name_size, UINT *out_qtype)
{
	UINT pos = 12;
	UINT name_pos = 0;
	if (pkt == NULL || pkt_len < 17 || out_name == NULL || out_name_size < 2)
	{
		return false;
	}
	out_name[0] = '\0';

	while (pos < pkt_len)
	{
		UCHAR label_len = pkt[pos++];
		if (label_len == 0)
		{
			break;
		}
		if ((label_len & 0xC0) != 0)
		{
			// Compression not expected in query QNAME
			return false;
		}
		if (pos + label_len > pkt_len)
		{
			return false;
		}
		if (name_pos > 0)
		{
			if (name_pos + 1 >= out_name_size)
			{
				return false;
			}
			out_name[name_pos++] = '.';
		}
		if (name_pos + label_len >= out_name_size)
		{
			return false;
		}
		Copy(out_name + name_pos, pkt + pos, label_len);
		name_pos += label_len;
		pos += label_len;
	}
	out_name[name_pos] = '\0';

	if (pos + 4 > pkt_len)
	{
		return false;
	}
	if (out_qtype != NULL)
	{
		*out_qtype = ((UINT)pkt[pos] << 8) | (UINT)pkt[pos + 1];
	}
	if (out_qname_end != NULL)
	{
		*out_qname_end = pos + 4;
	}
	return (name_pos > 0);
}

static UINT StSkipDnsName(const UCHAR *pkt, UINT pkt_len, UINT pos)
{
	UINT jumps = 0;
	while (pos < pkt_len && jumps < 16)
	{
		UCHAR c = pkt[pos];
		if (c == 0)
		{
			return pos + 1;
		}
		if ((c & 0xC0) == 0xC0)
		{
			if (pos + 2 > pkt_len)
			{
				return pkt_len + 1;
			}
			return pos + 2;
		}
		pos += 1 + c;
		jumps++;
	}
	return pkt_len + 1;
}

static void StExtractARecordsAndInject(SPLIT_TUNNEL_STATE *st, const UCHAR *resp, UINT resp_len)
{
	UINT qdcount, ancount, pos, i;
	if (st == NULL || resp == NULL || resp_len < 12)
	{
		return;
	}
	qdcount = ((UINT)resp[4] << 8) | (UINT)resp[5];
	ancount = ((UINT)resp[6] << 8) | (UINT)resp[7];
	pos = 12;

	for (i = 0; i < qdcount; i++)
	{
		pos = StSkipDnsName(resp, resp_len, pos);
		if (pos + 4 > resp_len)
		{
			return;
		}
		pos += 4;
	}

	for (i = 0; i < ancount; i++)
	{
		UINT rtype, rclass, ttl, rdlen;
		pos = StSkipDnsName(resp, resp_len, pos);
		if (pos + 10 > resp_len)
		{
			return;
		}
		rtype = ((UINT)resp[pos] << 8) | (UINT)resp[pos + 1];
		rclass = ((UINT)resp[pos + 2] << 8) | (UINT)resp[pos + 3];
		ttl = ((UINT)resp[pos + 4] << 24) | ((UINT)resp[pos + 5] << 16) |
			((UINT)resp[pos + 6] << 8) | (UINT)resp[pos + 7];
		rdlen = ((UINT)resp[pos + 8] << 8) | (UINT)resp[pos + 9];
		pos += 10;
		if (pos + rdlen > resp_len)
		{
			return;
		}
		if (rtype == 1 && rclass == 1 && rdlen == 4) // A record, IN
		{
			UINT host_ip = ((UINT)resp[pos] << 24) | ((UINT)resp[pos + 1] << 16) |
				((UINT)resp[pos + 2] << 8) | (UINT)resp[pos + 3];
			StAddDynamicIp4(st, host_ip, ttl);
		}
		pos += rdlen;
	}
}

static bool StForwardDnsUdp(const IP *upstream, const UCHAR *query, UINT query_len, UCHAR *resp, UINT resp_cap, UINT *out_resp_len)
{
	SOCKET s;
	struct sockaddr_in dst;
	DWORD timeout_ms = ST_DNS_TIMEOUT_MS;
	int r;
	bool ok = false;

	if (upstream == NULL || !IsIP4((IP *)upstream) || IsZeroIP((IP *)upstream))
	{
		return false;
	}
	s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	if (s == INVALID_SOCKET)
	{
		return false;
	}
	setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout_ms, sizeof(timeout_ms));
	setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&timeout_ms, sizeof(timeout_ms));

	Zero(&dst, sizeof(dst));
	dst.sin_family = AF_INET;
	dst.sin_port = htons(53);
	dst.sin_addr.S_un.S_un_b.s_b1 = upstream->address[12];
	dst.sin_addr.S_un.S_un_b.s_b2 = upstream->address[13];
	dst.sin_addr.S_un.S_un_b.s_b3 = upstream->address[14];
	dst.sin_addr.S_un.S_un_b.s_b4 = upstream->address[15];

	if (sendto(s, (const char *)query, (int)query_len, 0, (struct sockaddr *)&dst, sizeof(dst)) == (int)query_len)
	{
		r = recvfrom(s, (char *)resp, (int)resp_cap, 0, NULL, NULL);
		if (r >= 12)
		{
			*out_resp_len = (UINT)r;
			ok = true;
		}
	}
	closesocket(s);
	return ok;
}

static void StDnsProxyThread(THREAD *thread, void *param)
{
	SPLIT_TUNNEL_STATE *st = (SPLIT_TUNNEL_STATE *)param;
	UCHAR query[2048];
	UCHAR resp[2048];
	(void)thread;

	while (!st->DnsHalt)
	{
		struct sockaddr_in client_addr;
		int client_len = sizeof(client_addr);
		int qlen = recvfrom(st->DnsListenSock, (char *)query, sizeof(query), 0,
			(struct sockaddr *)&client_addr, &client_len);
		if (st->DnsHalt || qlen < 12)
		{
			if (st->DnsHalt)
			{
				break;
			}
			continue;
		}

		{
			char qname[SPLIT_TUNNEL_MAX_DOMAIN_LEN];
			UINT qtype = 0;
			bool matched = false;
			bool include_mode = false;
			IP upstream;
			UINT resp_len = 0;

			Zero(&upstream, sizeof(upstream));
			Zero(qname, sizeof(qname));

			if (StParseDnsQueryName(query, (UINT)qlen, NULL, qname, sizeof(qname), &qtype))
			{
				Lock(st->Lock);
				{
					if (st->Config != NULL && st->Config->Enabled)
					{
						include_mode = (st->Config->Mode == SPLIT_TUNNEL_MODE_INCLUDE);
						matched = SplitTunnelMatchDomain(st->Rules, qname);
					}
					if (include_mode)
					{
						// Include mode: matched domains -> VPN DNS; others -> Physical DNS
						if (matched && st->HasVpnDns4)
						{
							Copy(&upstream, &st->VpnDns4, sizeof(IP));
						}
						else if (st->HasPhysicalDns4)
						{
							Copy(&upstream, &st->PhysicalDns4, sizeof(IP));
						}
						else
						{
							SetIP(&upstream, 8, 8, 8, 8);
						}
					}
					else
					{
						// Exclude mode: matched domains -> Physical DNS; others -> VPN DNS
						if (matched && st->HasPhysicalDns4)
						{
							Copy(&upstream, &st->PhysicalDns4, sizeof(IP));
						}
						else if (st->HasVpnDns4)
						{
							Copy(&upstream, &st->VpnDns4, sizeof(IP));
						}
						else if (st->HasPhysicalDns4)
						{
							Copy(&upstream, &st->PhysicalDns4, sizeof(IP));
						}
						else
						{
							SetIP(&upstream, 1, 1, 1, 1);
						}
					}
				}
				Unlock(st->Lock);

				if (StForwardDnsUdp(&upstream, query, (UINT)qlen, resp, sizeof(resp), &resp_len))
				{
					if (matched)
					{
						// Inject returned A records BEFORE returning DNS reply to client app
						StExtractARecordsAndInject(st, resp, resp_len);
					}
					sendto(st->DnsListenSock, (const char *)resp, (int)resp_len, 0,
						(struct sockaddr *)&client_addr, client_len);
				}
			}
		}
	}
}

static bool StStartDnsProxy(SPLIT_TUNNEL_STATE *st)
{
	SOCKET s;
	struct sockaddr_in addr;
	if (st == NULL || st->DnsThread != NULL)
	{
		return false;
	}
	s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	if (s == INVALID_SOCKET)
	{
		return false;
	}
	Zero(&addr, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_port = htons(53);
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

	if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) != 0)
	{
		Debug("SplitTunnel: Failed to bind 127.0.0.1:53 (err=%d), falling back to connect-time resolution.\n", WSAGetLastError());
		closesocket(s);
		return false;
	}

	st->DnsListenSock = s;
	st->DnsHalt = false;
	st->DnsThread = NewThread(StDnsProxyThread, st);
	return (st->DnsThread != NULL);
}

static void StStopDnsProxy(SPLIT_TUNNEL_STATE *st)
{
	if (st == NULL)
	{
		return;
	}
	st->DnsHalt = true;
	if (st->DnsListenSock != INVALID_SOCKET)
	{
		closesocket(st->DnsListenSock);
		st->DnsListenSock = INVALID_SOCKET;
	}
	if (st->DnsThread != NULL)
	{
		WaitThread(st->DnsThread, 3000);
		ReleaseThread(st->DnsThread);
		st->DnsThread = NULL;
	}
	StRestoreAdapterDns(st);
}

// =====================================================================
// Apply / Reload rules
// =====================================================================

static void StEnsurePhysicalDnsBypassRoute(SPLIT_TUNNEL_STATE *st)
{
	ROUTE_ENTRY e;
	bool already_exists = false;
	if (st == NULL || !st->HasPhysicalDns4 || !st->HasPhysicalGateway4 || st->PhysicalIfId4 == 0)
	{
		return;
	}
	if (st->PhysicalDnsRoute != NULL)
	{
		return;
	}
	if (IsMyIPAddress(&st->PhysicalDns4))
	{
		return;
	}
	{
		UINT host_ip = ((UINT)st->PhysicalDns4.address[12] << 24) |
			((UINT)st->PhysicalDns4.address[13] << 16) |
			((UINT)st->PhysicalDns4.address[14] << 8) |
			((UINT)st->PhysicalDns4.address[15]);
		if (StMakeRoute4(host_ip, 32, &st->PhysicalGateway4, st->PhysicalIfId4, st->PhysicalMetric4, &e))
		{
			ROUTE_ENTRY *copy = Clone(&e, sizeof(ROUTE_ENTRY));
			if (AddRouteEntryEx(copy, &already_exists))
			{
				if (!already_exists)
				{
					st->PhysicalDnsRoute = copy;
				}
				else
				{
					FreeRouteEntry(copy);
				}
			}
			else
			{
				FreeRouteEntry(copy);
			}
		}
	}
}

static void StApplyStaticRoutesLocked(SPLIT_TUNNEL_STATE *st)
{
	IP gw;
	UINT if_id = 0, metric = 0;
	UINT i;

	StClearStaticRoutes(st);
	StClearDynamicRoutes(st);
	st->RulesApplied = false;

	if (st->Config == NULL || !st->Config->Enabled || st->Rules == NULL)
	{
		return;
	}

	if (!StGetTargetGateway4(st, &gw, &if_id, &metric))
	{
		// In Include mode, wait until t->DefaultGatewayByVLan arrives
		return;
	}

	for (i = 0; i < st->Rules->NumCidr4; i++)
	{
		ROUTE_ENTRY e;
		if (StMakeRoute4(st->Rules->Cidr4[i].Network, st->Rules->Cidr4[i].Prefix, &gw, if_id, metric, &e))
		{
			StAddStaticRouteEntry(st, &e);
		}
	}

	if (st->Config->IncludeIPv6 && st->Rules->NumCidr6 > 0)
	{
		// IPv6 routes require an IPv6 gateway on target interface; add when available
		IP zero_gw;
		Zero(&zero_gw, sizeof(zero_gw));
		for (i = 0; i < st->Rules->NumCidr6; i++)
		{
			ROUTE_ENTRY e6;
			ROUTE_ENTRY *best;
			Zero(&e6, sizeof(e6));
			IPv6AddrToIP(&e6.DestIP, &st->Rules->Cidr6[i].Network);
			SplitTunnelPrefixToMask6(st->Rules->Cidr6[i].Prefix, &e6.DestMask);
			best = GetBestRouteEntryEx(&e6.DestIP, (st->Config->Mode == SPLIT_TUNNEL_MODE_EXCLUDE) ? st->VlanIfId : 0);
			if (best != NULL && IsIP6(&best->GatewayIP))
			{
				Copy(&e6.GatewayIP, &best->GatewayIP, sizeof(IP));
				e6.InterfaceID = best->InterfaceID;
				e6.Metric = best->Metric;
				e6.IfMetric = best->IfMetric;
				if (st->Config->Mode == SPLIT_TUNNEL_MODE_INCLUDE)
				{
					e6.InterfaceID = st->VlanIfId;
				}
				StAddStaticRouteEntry(st, &e6);
			}
			if (best != NULL)
			{
				FreeRouteEntry(best);
			}
		}
	}

	st->RulesApplied = true;
}

static void StReloadConfig(SPLIT_TUNNEL_STATE *st, bool force)
{
	SPLIT_TUNNEL_CONFIG *new_cfg;
	SPLIT_TUNNEL_RULES *new_rules;
	UINT64 stamp;
	bool need_dns_proxy = false;
	bool has_domain_rules = false;

	if (st == NULL)
	{
		return;
	}

	new_cfg = SplitTunnelNewConfig();
	SplitTunnelLoadConfig(new_cfg);
	stamp = SplitTunnelGetConfigStamp(new_cfg);

	Lock(st->Lock);
	{
		if (!force && stamp == st->LastConfigStamp && st->Config != NULL)
		{
			Unlock(st->Lock);
			SplitTunnelFreeConfig(new_cfg);
			return;
		}
	}
	Unlock(st->Lock);

	new_rules = SplitTunnelCompileRules(new_cfg);

	Lock(st->Lock);
	{
		SplitTunnelFreeConfig(st->Config);
		SplitTunnelFreeRules(st->Rules);
		st->Config = new_cfg;
		st->Rules = new_rules;
		st->LastConfigStamp = stamp;
		st->IncludeModeActive = (new_cfg->Enabled && new_cfg->Mode == SPLIT_TUNNEL_MODE_INCLUDE);

		has_domain_rules = (new_rules->NumDomains > 0);
		need_dns_proxy = (new_cfg->Enabled && new_cfg->EnableDnsProxy && has_domain_rules);

		if (new_cfg->Enabled && new_cfg->Mode == SPLIT_TUNNEL_MODE_EXCLUDE)
		{
			StEnsurePhysicalDnsBypassRoute(st);
		}
		StApplyStaticRoutesLocked(st);
		st->NextDomainRefreshTick = Tick64() + ST_DOMAIN_REFRESH_INTERVAL_MS;
	}
	Unlock(st->Lock);

	// Manage local Split-DNS proxy lifecycle outside lock
	if (need_dns_proxy)
	{
		if (st->DnsThread == NULL)
		{
			if (StStartDnsProxy(st))
			{
				if (st->VlanAlias[0] != L'\0')
				{
					st->DnsRedirected = StRedirectAdapterDnsToLocal(st->VlanAlias);
				}
			}
		}
	}
	else if (st->DnsThread != NULL || st->DnsRedirected)
	{
		StStopDnsProxy(st);
	}

	if (new_cfg->Enabled && new_cfg->ResolveDomainsOnConnect && has_domain_rules)
	{
		StTriggerDomainResolveAsync(st);
	}
}

// =====================================================================
// Public Session Hooks (called from VLanWin32.c)
// =====================================================================

void *SplitTunnelStart(SESSION *s, ROUTE_TRACKING *t)
{
	SPLIT_TUNNEL_STATE *st;
	if (s == NULL || t == NULL)
	{
		return NULL;
	}

	// Recover DNS if a previous process crashed while redirecting
	StRestoreDnsFromBackupIfPresent();

	st = ZeroMalloc(sizeof(SPLIT_TUNNEL_STATE));
	st->Lock = NewLock();
	st->StaticRoutes = NewList(NULL);
	st->DynamicRoutes = NewList(NULL);
	st->DnsListenSock = INVALID_SOCKET;
	st->VlanIfId = t->VLanInterfaceId;
	StGetInterfaceAliasW(t->VLanInterfaceId, st->VlanAlias, sizeof(st->VlanAlias) / sizeof(wchar_t));

	// Capture physical IPv4 gateway & interface before VPN modifies default gateway
	if (t->RouteToEight != NULL && IsIP4(&t->RouteToEight->GatewayIP) && !IsZeroIP(&t->RouteToEight->GatewayIP))
	{
		st->HasPhysicalGateway4 = true;
		Copy(&st->PhysicalGateway4, &t->RouteToEight->GatewayIP, sizeof(IP));
		st->PhysicalIfId4 = t->RouteToEight->InterfaceID;
		st->PhysicalMetric4 = t->RouteToEight->Metric;
	}
	else if (t->RouteToServer != NULL && IsIP4(&t->RouteToServer->GatewayIP) && !IsZeroIP(&t->RouteToServer->GatewayIP))
	{
		st->HasPhysicalGateway4 = true;
		Copy(&st->PhysicalGateway4, &t->RouteToServer->GatewayIP, sizeof(IP));
		st->PhysicalIfId4 = t->RouteToServer->InterfaceID;
		st->PhysicalMetric4 = t->RouteToServer->Metric;
	}

	// Capture physical DNS server
	if (!IsZeroIP(&s->DefaultDns) && IsIP4(&s->DefaultDns) && s->DefaultDns.address[12] != 127)
	{
		st->HasPhysicalDns4 = true;
		Copy(&st->PhysicalDns4, &s->DefaultDns, sizeof(IP));
	}
	else if (st->PhysicalIfId4 != 0 && StGetAdapterDns4(st->PhysicalIfId4, &st->PhysicalDns4))
	{
		st->HasPhysicalDns4 = true;
	}

	StReloadConfig(st, true);
	st->NextReloadCheckTick = Tick64() + ST_RELOAD_CHECK_INTERVAL_MS;

	Debug("SplitTunnel: Started (has_phys_gw=%u, if_id=%u, include_mode=%u, rules=%u).\n",
		st->HasPhysicalGateway4, st->PhysicalIfId4, st->IncludeModeActive,
		st->Rules ? st->Rules->NumCidr4 : 0);

	return st;
}

bool SplitTunnelIsIncludeMode(void *state)
{
	SPLIT_TUNNEL_STATE *st = (SPLIT_TUNNEL_STATE *)state;
	if (st == NULL)
	{
		return false;
	}
	return st->IncludeModeActive;
}

void SplitTunnelTick(SESSION *s, ROUTE_TRACKING *t, void *state)
{
	SPLIT_TUNNEL_STATE *st = (SPLIT_TUNNEL_STATE *)state;
	UINT64 now = Tick64();
	bool need_apply_include = false;
	(void)s;

	if (st == NULL || t == NULL)
	{
		return;
	}

	// Capture VPN virtual gateway once DHCP finishes
	if (t->DefaultGatewayByVLan != NULL && IsIP4(&t->DefaultGatewayByVLan->GatewayIP))
	{
		bool is_reload_due = (now >= st->NextReloadCheckTick);
		Lock(st->Lock);
		{
			if (!st->HasVpnGateway4 || CmpIpAddr(&st->VpnGateway4, &t->DefaultGatewayByVLan->GatewayIP) != 0)
			{
				st->HasVpnGateway4 = true;
				Copy(&st->VpnGateway4, &t->DefaultGatewayByVLan->GatewayIP, sizeof(IP));
				st->VpnMetric4 = t->DefaultGatewayByVLan->Metric;
				if (st->IncludeModeActive)
				{
					need_apply_include = true;
				}
			}
			if (!st->HasVpnDns4 && !st->DnsRedirected)
			{
				IP vdns;
				if (StGetAdapterDns4(st->VlanIfId, &vdns))
				{
					Copy(&st->VpnDns4, &vdns, sizeof(IP));
					st->HasVpnDns4 = true;
				}
			}
		}
		Unlock(st->Lock);

		// In Include mode, remove the VPN adapter's 0.0.0.0/0 default route so only listed traffic uses VPN
		if (st->IncludeModeActive && (need_apply_include || is_reload_due))
		{
			DeleteRouteEntry(t->DefaultGatewayByVLan);
		}
	}

	if (need_apply_include)
	{
		Lock(st->Lock);
		StApplyStaticRoutesLocked(st);
		Unlock(st->Lock);
		StTriggerDomainResolveAsync(st);
	}

	if (now >= st->NextReloadCheckTick)
	{
		st->NextReloadCheckTick = now + ST_RELOAD_CHECK_INTERVAL_MS;
		StReloadConfig(st, false);
	}

	if (now >= st->NextDomainRefreshTick)
	{
		st->NextDomainRefreshTick = now + ST_DOMAIN_REFRESH_INTERVAL_MS;
		StTriggerDomainResolveAsync(st);
	}
}

void SplitTunnelStop(SESSION *s, ROUTE_TRACKING *t, void *state)
{
	SPLIT_TUNNEL_STATE *st = (SPLIT_TUNNEL_STATE *)state;
	(void)s;
	(void)t;

	if (st == NULL)
	{
		return;
	}

	st->Halt = true;
	StStopDnsProxy(st);

	if (st->ResolveThread != NULL)
	{
		WaitThread(st->ResolveThread, 5000);
		ReleaseThread(st->ResolveThread);
		st->ResolveThread = NULL;
	}

	Lock(st->Lock);
	{
		StClearDynamicRoutes(st);
		StClearStaticRoutes(st);
		if (st->PhysicalDnsRoute != NULL)
		{
			DeleteRouteEntry(st->PhysicalDnsRoute);
			FreeRouteEntry(st->PhysicalDnsRoute);
			st->PhysicalDnsRoute = NULL;
		}
		SplitTunnelFreeConfig(st->Config);
		SplitTunnelFreeRules(st->Rules);
		st->Config = NULL;
		st->Rules = NULL;
	}
	Unlock(st->Lock);

	ReleaseList(st->StaticRoutes);
	ReleaseList(st->DynamicRoutes);
	DeleteLock(st->Lock);
	Free(st);
	Win32FlushDnsCache();
}

// =====================================================================
// GeoIP Downloader
// =====================================================================

bool SplitTunnelDownloadGeoIp(const char *url_template, const char *country_code,
	wchar_t *status_msg, UINT status_msg_size, UINT *out_count)
{
	char cc[8];
	char url[SPLIT_TUNNEL_MAX_URL_LEN];
	wchar_t url_w[SPLIT_TUNNEL_MAX_URL_LEN];
	wchar_t final_path[SPLIT_TUNNEL_MAX_PATH_LEN];
	wchar_t tmp_path[SPLIT_TUNNEL_MAX_PATH_LEN];
	HRESULT hr;
	UINT valid = 0;

	if (out_count != NULL)
	{
		*out_count = 0;
	}
	SplitTunnelNormalizeCountryCode(country_code, cc, sizeof(cc));
	if (cc[0] == '\0')
	{
		if (status_msg != NULL)
		{
			UniStrCpy(status_msg, status_msg_size, L"Invalid 2-letter country code.");
		}
		return false;
	}

	if (url_template == NULL || url_template[0] == '\0')
	{
		url_template = SPLIT_TUNNEL_DEFAULT_GEOIP_URL;
	}

	// Build URL safely (replace first "%s" without printf format-string risk)
	{
		const char *ph = strstr(url_template, "%s");
		if (ph != NULL)
		{
			UINT prefix_len = (UINT)(ph - url_template);
			if (prefix_len >= sizeof(url))
			{
				prefix_len = sizeof(url) - 1;
			}
			Copy(url, url_template, prefix_len);
			url[prefix_len] = '\0';
			StrCat(url, sizeof(url), cc);
			StrCat(url, sizeof(url), (char *)(ph + 2));
		}
		else
		{
			StrCpy(url, sizeof(url), (char *)url_template);
		}
	}
	Utf8ToUni(url_w, sizeof(url_w), (BYTE *)url, StrLen(url));

	if (!SplitTunnelGetGeoIpFilePathW(cc, final_path, sizeof(final_path)))
	{
		return false;
	}
	UniFormat(tmp_path, sizeof(tmp_path), L"%s.tmp", final_path);
	DeleteFileW(tmp_path);

	hr = URLDownloadToFileW(NULL, url_w, tmp_path, 0, NULL);
	if (FAILED(hr))
	{
		DeleteFileW(tmp_path);
		if (status_msg != NULL)
		{
			UniFormat(status_msg, status_msg_size, L"%S: download failed (0x%08X)", cc, (UINT)hr);
		}
		return false;
	}

	if (!SplitTunnelValidateGeoIpFileW(tmp_path, &valid))
	{
		DeleteFileW(tmp_path);
		if (status_msg != NULL)
		{
			UniFormat(status_msg, status_msg_size, L"%S: downloaded file has no valid CIDR entries", cc);
		}
		return false;
	}

	MoveFileExW(tmp_path, final_path, MOVEFILE_REPLACE_EXISTING);
	if (out_count != NULL)
	{
		*out_count = valid;
	}
	if (status_msg != NULL)
	{
		UniFormat(status_msg, status_msg_size, L"%S: %u CIDR entries updated", cc, valid);
	}
	return true;
}

// =====================================================================
// Win32 Configuration Dialog (simple modal form for vpncmgr)
// =====================================================================

#define ST_IDC_ENABLE			1001
#define ST_IDC_MODE_EXCLUDE		1002
#define ST_IDC_MODE_INCLUDE		1003
#define ST_IDC_DOMAINS			1004
#define ST_IDC_DOMAINS_IMPORT	1005
#define ST_IDC_DOMAINS_CLEAR	1006
#define ST_IDC_IPS				1007
#define ST_IDC_IPS_IMPORT		1008
#define ST_IDC_IPS_CLEAR		1009
#define ST_IDC_GEOIP_CODES		1010
#define ST_IDC_GEOIP_URL		1011
#define ST_IDC_GEOIP_DOWNLOAD	1012
#define ST_IDC_GEOIP_IMPORT		1013
#define ST_IDC_GEOIP_STATUS		1014
#define ST_IDC_DNS_PROXY		1015
#define ST_IDC_RESOLVE_CONNECT	1016
#define ST_IDC_INCLUDE_IPV6		1017
#define ST_IDC_OPEN_FOLDER		1018
#define ST_IDC_SAVE				IDOK
#define ST_IDC_CANCEL			IDCANCEL

#define ST_WM_GEOIP_DONE		(WM_USER + 210)

typedef struct ST_DLG_CTX
{
	HWND hWnd;
	HFONT hFont;
	HFONT hBoldFont;
	bool Closed;
	bool Saved;
	bool Downloading;
	SPLIT_TUNNEL_CONFIG *Config;
} ST_DLG_CTX;

typedef struct ST_GEOIP_DL_PARAM
{
	HWND hWnd;
	char Countries[SPLIT_TUNNEL_MAX_COUNTRIES_LEN];
	char UrlTemplate[SPLIT_TUNNEL_MAX_URL_LEN];
	wchar_t ResultMsg[1024];
} ST_GEOIP_DL_PARAM;

static wchar_t *StJoinLinesToWide(LIST *list)
{
	UINT i;
	BUF *b = NewBuf();
	wchar_t *w;
	if (list != NULL)
	{
		for (i = 0; i < LIST_NUM(list); i++)
		{
			char *s = (char *)LIST_DATA(list, i);
			if (s != NULL && s[0] != '\0')
			{
				WriteBuf(b, s, StrLen(s));
				WriteBuf(b, "\r\n", 2);
			}
		}
	}
	WriteBuf(b, "", 1);
	{
		UINT ulen = StrLen((char *)b->Buf);
		UINT wbytes = (ulen + 4) * sizeof(wchar_t);
		w = ZeroMalloc(wbytes);
		Utf8ToUni(w, wbytes, (BYTE *)b->Buf, ulen);
	}
	FreeBuf(b);
	return w;
}

static LIST *StSplitWideTextToList(const wchar_t *text, bool as_domain)
{
	LIST *list = NewList(NULL);
	UINT utf8_size;
	char *utf8;
	char *p;
	char line[1024];
	UINT li = 0;

	if (text == NULL || text[0] == L'\0')
	{
		return list;
	}
	utf8_size = CalcUniToUtf8((wchar_t *)text) + 4;
	utf8 = ZeroMalloc(utf8_size);
	UniToUtf8((BYTE *)utf8, utf8_size, (wchar_t *)text);

	p = utf8;
	for (;;)
	{
		char c = *p;
		if (c == '\r' || c == '\n' || c == '\0')
		{
			if (li > 0)
			{
				line[li] = '\0';
				if (as_domain)
				{
					char norm[SPLIT_TUNNEL_MAX_DOMAIN_LEN];
					SplitTunnelNormalizeDomainLine(line, norm, sizeof(norm));
					if (norm[0] != '\0')
					{
						Add(list, CopyStr(norm));
					}
				}
				else
				{
					Trim(line);
					if (line[0] != '\0' && line[0] != '#' && line[0] != ';')
					{
						Add(list, CopyStr(line));
					}
				}
				li = 0;
			}
			if (c == '\0')
			{
				break;
			}
		}
		else if (li + 1 < sizeof(line))
		{
			line[li++] = c;
		}
		p++;
	}

	Free(utf8);
	return list;
}

static wchar_t *StGetControlTextW(HWND hWnd, int id)
{
	HWND hCtrl = GetDlgItem(hWnd, id);
	int len = GetWindowTextLengthW(hCtrl);
	wchar_t *buf = ZeroMalloc((len + 2) * sizeof(wchar_t));
	if (len > 0)
	{
		GetWindowTextW(hCtrl, buf, len + 1);
	}
	return buf;
}

static void StAppendTextFileToEdit(HWND hWnd, int edit_id)
{
	OPENFILENAMEW ofn;
	wchar_t file_buf[MAX_PATH];
	BUF *b;
	wchar_t *existing;
	UINT existing_len;
	wchar_t *incoming;
	UINT incoming_len;
	wchar_t *combined;

	Zero(file_buf, sizeof(file_buf));
	Zero(&ofn, sizeof(ofn));
	ofn.lStructSize = sizeof(ofn);
	ofn.hwndOwner = hWnd;
	ofn.lpstrFilter = L"Text / Zone Files (*.txt;*.zone;*.lst;*.cidr)\0*.txt;*.zone;*.lst;*.cidr\0All Files (*.*)\0*.*\0\0";
	ofn.lpstrFile = file_buf;
	ofn.nMaxFile = MAX_PATH;
	ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
	ofn.lpstrTitle = L"Import list file";

	if (!GetOpenFileNameW(&ofn))
	{
		return;
	}

	b = ReadDumpW(file_buf);
	if (b == NULL || b->Size == 0)
	{
		FreeBuf(b);
		MessageBoxW(hWnd, L"Could not read the selected file.", L"Split Tunneling", MB_ICONERROR);
		return;
	}
	// Ensure NUL-terminated UTF-8 buffer
	WriteBuf(b, "", 1);
	{
		UINT ulen = StrLen((char *)b->Buf);
		incoming_len = ulen + 4;
		incoming = ZeroMalloc(incoming_len * sizeof(wchar_t));
		Utf8ToUni(incoming, incoming_len * sizeof(wchar_t), (BYTE *)b->Buf, ulen);
	}
	FreeBuf(b);

	existing = StGetControlTextW(hWnd, edit_id);
	existing_len = UniStrLen(existing);
	{
		UINT combined_bytes = (existing_len + UniStrLen(incoming) + 8) * sizeof(wchar_t);
		combined = ZeroMalloc(combined_bytes);
		if (existing_len > 0)
		{
			UniStrCpy(combined, combined_bytes, existing);
			if (existing[existing_len - 1] != L'\n')
			{
				UniStrCat(combined, combined_bytes, L"\r\n");
			}
		}
		UniStrCat(combined, combined_bytes, incoming);
	}
	SetDlgItemTextW(hWnd, edit_id, combined);

	Free(existing);
	Free(incoming);
	Free(combined);
}

static void StUpdateGeoIpStatusText(HWND hWnd)
{
	wchar_t *codes_w = StGetControlTextW(hWnd, ST_IDC_GEOIP_CODES);
	char codes[SPLIT_TUNNEL_MAX_COUNTRIES_LEN];
	LIST *list;
	wchar_t status[1024];
	UINT i, total = 0;

	UniToUtf8((BYTE *)codes, sizeof(codes), codes_w);
	Free(codes_w);

	list = SplitTunnelParseCountryCodes(codes);
	if (LIST_NUM(list) == 0)
	{
		SetDlgItemTextW(hWnd, ST_IDC_GEOIP_STATUS, L"GeoIP: none selected (example: IR, DE, US)");
		SplitTunnelFreeStringList(list);
		return;
	}

	UniStrCpy(status, sizeof(status), L"GeoIP status: ");
	for (i = 0; i < LIST_NUM(list); i++)
	{
		char *cc = (char *)LIST_DATA(list, i);
		bool exists = false;
		UINT count = SplitTunnelCountGeoIpEntries(cc, NULL, &exists);
		wchar_t part[128];
		total += count;
		if (i > 0)
		{
			UniStrCat(status, sizeof(status), L" | ");
		}
		if (exists)
		{
			UniFormat(part, sizeof(part), L"%S: %u CIDRs", cc, count);
		}
		else
		{
			UniFormat(part, sizeof(part), L"%S: not downloaded", cc);
		}
		UniStrCat(status, sizeof(status), part);
	}
	SplitTunnelFreeStringList(list);

	{
		wchar_t tail[64];
		UniFormat(tail, sizeof(tail), L"  (total: %u)", total);
		UniStrCat(status, sizeof(status), tail);
	}
	SetDlgItemTextW(hWnd, ST_IDC_GEOIP_STATUS, status);
}

static void StImportGeoIpZoneFile(HWND hWnd)
{
	OPENFILENAMEW ofn;
	wchar_t file_buf[MAX_PATH];
	wchar_t *codes_w;
	char codes[SPLIT_TUNNEL_MAX_COUNTRIES_LEN];
	LIST *list;
	char cc[8];
	wchar_t dst_path[SPLIT_TUNNEL_MAX_PATH_LEN];
	UINT valid = 0;

	codes_w = StGetControlTextW(hWnd, ST_IDC_GEOIP_CODES);
	UniToUtf8((BYTE *)codes, sizeof(codes), codes_w);
	Free(codes_w);

	list = SplitTunnelParseCountryCodes(codes);
	if (LIST_NUM(list) == 0)
	{
		SplitTunnelFreeStringList(list);
		MessageBoxW(hWnd, L"Please enter a 2-letter country code first (for example: IR).", L"GeoIP Import", MB_ICONINFORMATION);
		return;
	}
	StrCpy(cc, sizeof(cc), (char *)LIST_DATA(list, 0));
	SplitTunnelFreeStringList(list);

	Zero(file_buf, sizeof(file_buf));
	Zero(&ofn, sizeof(ofn));
	ofn.lStructSize = sizeof(ofn);
	ofn.hwndOwner = hWnd;
	ofn.lpstrFilter = L"GeoIP CIDR Zone Files (*.zone;*.txt;*.cidr)\0*.zone;*.txt;*.cidr\0All Files (*.*)\0*.*\0\0";
	ofn.lpstrFile = file_buf;
	ofn.nMaxFile = MAX_PATH;
	ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
	ofn.lpstrTitle = L"Import GeoIP CIDR zone file";

	if (!GetOpenFileNameW(&ofn))
	{
		return;
	}
	if (!SplitTunnelValidateGeoIpFileW(file_buf, &valid))
	{
		MessageBoxW(hWnd, L"The selected file does not contain valid IPv4/IPv6 CIDR lines.", L"GeoIP Import", MB_ICONERROR);
		return;
	}
	if (SplitTunnelGetGeoIpFilePathW(cc, dst_path, sizeof(dst_path)))
	{
		if (CopyFileW(file_buf, dst_path, FALSE))
		{
			wchar_t msg[256];
			UniFormat(msg, sizeof(msg), L"Imported %u CIDR entries for country '%S'.", valid, cc);
			SetDlgItemTextW(hWnd, ST_IDC_GEOIP_STATUS, msg);
			MessageBoxW(hWnd, msg, L"GeoIP Import", MB_ICONINFORMATION);
		}
		else
		{
			MessageBoxW(hWnd, L"Failed to copy GeoIP file into config folder.", L"GeoIP Import", MB_ICONERROR);
		}
	}
}

static void StGeoIpDownloadThread(THREAD *t, void *param)
{
	ST_GEOIP_DL_PARAM *p = (ST_GEOIP_DL_PARAM *)param;
	LIST *countries;
	UINT i, ok_count = 0;
	(void)t;

	countries = SplitTunnelParseCountryCodes(p->Countries);
	UniStrCpy(p->ResultMsg, sizeof(p->ResultMsg), L"");

	for (i = 0; i < LIST_NUM(countries); i++)
	{
		char *cc = (char *)LIST_DATA(countries, i);
		wchar_t one[256];
		UINT cnt = 0;
		bool ok = SplitTunnelDownloadGeoIp(p->UrlTemplate, cc, one, sizeof(one), &cnt);
		if (ok)
		{
			ok_count++;
		}
		if (i > 0)
		{
			UniStrCat(p->ResultMsg, sizeof(p->ResultMsg), L"\n");
		}
		UniStrCat(p->ResultMsg, sizeof(p->ResultMsg), one);
	}
	SplitTunnelFreeStringList(countries);

	PostMessageW(p->hWnd, ST_WM_GEOIP_DONE, (WPARAM)ok_count, (LPARAM)p);
}

static void StSaveDialogToConfig(HWND hWnd, SPLIT_TUNNEL_CONFIG *cfg)
{
	wchar_t *domains_w;
	wchar_t *ips_w;
	wchar_t *codes_w;
	wchar_t *url_w;

	cfg->Enabled = (IsDlgButtonChecked(hWnd, ST_IDC_ENABLE) == BST_CHECKED);
	cfg->Mode = (IsDlgButtonChecked(hWnd, ST_IDC_MODE_INCLUDE) == BST_CHECKED)
		? SPLIT_TUNNEL_MODE_INCLUDE : SPLIT_TUNNEL_MODE_EXCLUDE;
	cfg->EnableDnsProxy = (IsDlgButtonChecked(hWnd, ST_IDC_DNS_PROXY) == BST_CHECKED);
	cfg->ResolveDomainsOnConnect = (IsDlgButtonChecked(hWnd, ST_IDC_RESOLVE_CONNECT) == BST_CHECKED);
	cfg->IncludeIPv6 = (IsDlgButtonChecked(hWnd, ST_IDC_INCLUDE_IPV6) == BST_CHECKED);

	domains_w = StGetControlTextW(hWnd, ST_IDC_DOMAINS);
	SplitTunnelFreeStringList(cfg->Domains);
	cfg->Domains = StSplitWideTextToList(domains_w, true);
	Free(domains_w);

	ips_w = StGetControlTextW(hWnd, ST_IDC_IPS);
	SplitTunnelFreeStringList(cfg->IpLines);
	cfg->IpLines = StSplitWideTextToList(ips_w, false);
	Free(ips_w);

	codes_w = StGetControlTextW(hWnd, ST_IDC_GEOIP_CODES);
	UniToUtf8((BYTE *)cfg->GeoIpCountries, sizeof(cfg->GeoIpCountries), codes_w);
	Free(codes_w);

	url_w = StGetControlTextW(hWnd, ST_IDC_GEOIP_URL);
	UniToUtf8((BYTE *)cfg->GeoIpUrlTemplate, sizeof(cfg->GeoIpUrlTemplate), url_w);
	Trim(cfg->GeoIpUrlTemplate);
	if (cfg->GeoIpUrlTemplate[0] == '\0')
	{
		StrCpy(cfg->GeoIpUrlTemplate, sizeof(cfg->GeoIpUrlTemplate), SPLIT_TUNNEL_DEFAULT_GEOIP_URL);
	}
	Free(url_w);
}

static HWND StCreateCtrl(HWND parent, HFONT font, const wchar_t *cls, const wchar_t *text,
	DWORD style, DWORD exstyle, int x, int y, int w, int h, int id)
{
	HWND ctrl = CreateWindowExW(exstyle, cls, text, WS_CHILD | WS_VISIBLE | style,
		x, y, w, h, parent, (HMENU)(INT_PTR)id, GetModuleHandleW(NULL), NULL);
	if (ctrl != NULL && font != NULL)
	{
		SendMessageW(ctrl, WM_SETFONT, (WPARAM)font, TRUE);
	}
	return ctrl;
}

static LRESULT CALLBACK StDialogWndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
	ST_DLG_CTX *ctx = (ST_DLG_CTX *)GetWindowLongPtrW(hWnd, GWLP_USERDATA);

	switch (msg)
	{
	case WM_CREATE:
		{
			CREATESTRUCTW *cs = (CREATESTRUCTW *)lParam;
			ctx = (ST_DLG_CTX *)cs->lpCreateParams;
			SetWindowLongPtrW(hWnd, GWLP_USERDATA, (LONG_PTR)ctx);
			ctx->hWnd = hWnd;

			ctx->hFont = CreateFontW(-12, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
				DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
				CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
			ctx->hBoldFont = CreateFontW(-12, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
				DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
				CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");

			{
				const int pad = 14;
				const int full_w = 576;
				int y = 12;
				wchar_t *tmp;
				wchar_t wbuf[SPLIT_TUNNEL_MAX_URL_LEN];

				StCreateCtrl(hWnd, ctx->hBoldFont, L"BUTTON",
					L"Enable Split Tunneling (Domain / IP / GeoIP routing)",
					BS_AUTOCHECKBOX | WS_TABSTOP, 0, pad, y, full_w, 22, ST_IDC_ENABLE);
				y += 28;

				StCreateCtrl(hWnd, ctx->hFont, L"BUTTON",
					L"Exclude Mode — Bypass VPN (listed items go DIRECT)",
					BS_AUTORADIOBUTTON | WS_GROUP | WS_TABSTOP, 0, pad + 8, y, 300, 20, ST_IDC_MODE_EXCLUDE);
				StCreateCtrl(hWnd, ctx->hFont, L"BUTTON",
					L"Include Mode — Only listed items use VPN",
					BS_AUTORADIOBUTTON | WS_TABSTOP, 0, pad + 320, y, 256, 20, ST_IDC_MODE_INCLUDE);
				y += 30;

				// Domains
				StCreateCtrl(hWnd, ctx->hBoldFont, L"STATIC",
					L"Domains (one per line, supports *.example.com):",
					0, 0, pad, y, 380, 18, -1);
				StCreateCtrl(hWnd, ctx->hFont, L"BUTTON", L"Import...",
					BS_PUSHBUTTON | WS_TABSTOP, 0, pad + full_w - 156, y - 3, 75, 22, ST_IDC_DOMAINS_IMPORT);
				StCreateCtrl(hWnd, ctx->hFont, L"BUTTON", L"Clear",
					BS_PUSHBUTTON | WS_TABSTOP, 0, pad + full_w - 75, y - 3, 75, 22, ST_IDC_DOMAINS_CLEAR);
				y += 22;
				StCreateCtrl(hWnd, ctx->hFont, L"EDIT", L"",
					ES_MULTILINE | ES_AUTOVSCROLL | ES_WANTRETURN | WS_VSCROLL | WS_TABSTOP,
					WS_EX_CLIENTEDGE, pad, y, full_w, 108, ST_IDC_DOMAINS);
				y += 118;

				// IPs / CIDR
				StCreateCtrl(hWnd, ctx->hBoldFont, L"STATIC",
					L"IPs / CIDR Ranges (one per line, e.g. 1.2.3.4 or 10.0.0.0/8):",
					0, 0, pad, y, 400, 18, -1);
				StCreateCtrl(hWnd, ctx->hFont, L"BUTTON", L"Import...",
					BS_PUSHBUTTON | WS_TABSTOP, 0, pad + full_w - 156, y - 3, 75, 22, ST_IDC_IPS_IMPORT);
				StCreateCtrl(hWnd, ctx->hFont, L"BUTTON", L"Clear",
					BS_PUSHBUTTON | WS_TABSTOP, 0, pad + full_w - 75, y - 3, 75, 22, ST_IDC_IPS_CLEAR);
				y += 22;
				StCreateCtrl(hWnd, ctx->hFont, L"EDIT", L"",
					ES_MULTILINE | ES_AUTOVSCROLL | ES_WANTRETURN | WS_VSCROLL | WS_TABSTOP,
					WS_EX_CLIENTEDGE, pad, y, full_w, 108, ST_IDC_IPS);
				y += 118;

				// GeoIP section
				StCreateCtrl(hWnd, ctx->hBoldFont, L"STATIC",
					L"GeoIP Country Codes (comma-separated, e.g. IR, DE, TR, US):",
					0, 0, pad, y, full_w, 18, -1);
				y += 20;
				StCreateCtrl(hWnd, ctx->hFont, L"EDIT", L"",
					ES_AUTOHSCROLL | WS_TABSTOP, WS_EX_CLIENTEDGE, pad, y, 300, 23, ST_IDC_GEOIP_CODES);
				StCreateCtrl(hWnd, ctx->hFont, L"BUTTON", L"Download / Update",
					BS_PUSHBUTTON | WS_TABSTOP, 0, pad + 310, y - 1, 130, 25, ST_IDC_GEOIP_DOWNLOAD);
				StCreateCtrl(hWnd, ctx->hFont, L"BUTTON", L"Import .zone...",
					BS_PUSHBUTTON | WS_TABSTOP, 0, pad + 448, y - 1, 128, 25, ST_IDC_GEOIP_IMPORT);
				y += 30;

				StCreateCtrl(hWnd, ctx->hFont, L"STATIC", L"GeoIP URL:",
					0, 0, pad, y + 3, 72, 18, -1);
				StCreateCtrl(hWnd, ctx->hFont, L"EDIT", L"",
					ES_AUTOHSCROLL | WS_TABSTOP, WS_EX_CLIENTEDGE, pad + 74, y, full_w - 74, 22, ST_IDC_GEOIP_URL);
				y += 27;

				StCreateCtrl(hWnd, ctx->hFont, L"STATIC", L"GeoIP: none selected",
					SS_ENDELLIPSIS, 0, pad, y, full_w, 18, ST_IDC_GEOIP_STATUS);
				y += 26;

				// Options
				StCreateCtrl(hWnd, ctx->hFont, L"BUTTON",
					L"Enable Local Split-DNS Proxy (127.0.0.1:53) for wildcard/CDN domains",
					BS_AUTOCHECKBOX | WS_TABSTOP, 0, pad, y, full_w, 20, ST_IDC_DNS_PROXY);
				y += 22;
				StCreateCtrl(hWnd, ctx->hFont, L"BUTTON",
					L"Resolve listed domains immediately on connect/reload",
					BS_AUTOCHECKBOX | WS_TABSTOP, 0, pad, y, 350, 20, ST_IDC_RESOLVE_CONNECT);
				StCreateCtrl(hWnd, ctx->hFont, L"BUTTON",
					L"Include IPv6 CIDR rules",
					BS_AUTOCHECKBOX | WS_TABSTOP, 0, pad + 365, y, 200, 20, ST_IDC_INCLUDE_IPV6);
				y += 32;

				// Bottom bar
				StCreateCtrl(hWnd, ctx->hFont, L"BUTTON", L"Open Folder",
					BS_PUSHBUTTON | WS_TABSTOP, 0, pad, y, 105, 28, ST_IDC_OPEN_FOLDER);
				StCreateCtrl(hWnd, ctx->hBoldFont, L"BUTTON", L"Save && Apply",
					BS_DEFPUSHBUTTON | WS_TABSTOP, 0, pad + full_w - 210, y, 105, 28, ST_IDC_SAVE);
				StCreateCtrl(hWnd, ctx->hFont, L"BUTTON", L"Cancel",
					BS_PUSHBUTTON | WS_TABSTOP, 0, pad + full_w - 98, y, 98, 28, ST_IDC_CANCEL);

				// Populate existing config
				CheckDlgButton(hWnd, ST_IDC_ENABLE, ctx->Config->Enabled ? BST_CHECKED : BST_UNCHECKED);
				CheckRadioButton(hWnd, ST_IDC_MODE_EXCLUDE, ST_IDC_MODE_INCLUDE,
					(ctx->Config->Mode == SPLIT_TUNNEL_MODE_INCLUDE) ? ST_IDC_MODE_INCLUDE : ST_IDC_MODE_EXCLUDE);
				CheckDlgButton(hWnd, ST_IDC_DNS_PROXY, ctx->Config->EnableDnsProxy ? BST_CHECKED : BST_UNCHECKED);
				CheckDlgButton(hWnd, ST_IDC_RESOLVE_CONNECT, ctx->Config->ResolveDomainsOnConnect ? BST_CHECKED : BST_UNCHECKED);
				CheckDlgButton(hWnd, ST_IDC_INCLUDE_IPV6, ctx->Config->IncludeIPv6 ? BST_CHECKED : BST_UNCHECKED);

				tmp = StJoinLinesToWide(ctx->Config->Domains);
				SetDlgItemTextW(hWnd, ST_IDC_DOMAINS, tmp);
				Free(tmp);

				tmp = StJoinLinesToWide(ctx->Config->IpLines);
				SetDlgItemTextW(hWnd, ST_IDC_IPS, tmp);
				Free(tmp);

				Utf8ToUni(wbuf, sizeof(wbuf), (BYTE *)ctx->Config->GeoIpCountries, StrLen(ctx->Config->GeoIpCountries));
				SetDlgItemTextW(hWnd, ST_IDC_GEOIP_CODES, wbuf);

				Utf8ToUni(wbuf, sizeof(wbuf), (BYTE *)ctx->Config->GeoIpUrlTemplate, StrLen(ctx->Config->GeoIpUrlTemplate));
				SetDlgItemTextW(hWnd, ST_IDC_GEOIP_URL, wbuf);

				StUpdateGeoIpStatusText(hWnd);
			}
			return 0;
		}

	case ST_WM_GEOIP_DONE:
		{
			ST_GEOIP_DL_PARAM *p = (ST_GEOIP_DL_PARAM *)lParam;
			if (ctx != NULL)
			{
				ctx->Downloading = false;
			}
			EnableWindow(GetDlgItem(hWnd, ST_IDC_GEOIP_DOWNLOAD), TRUE);
			SetDlgItemTextW(hWnd, ST_IDC_GEOIP_DOWNLOAD, L"Download / Update");
			StUpdateGeoIpStatusText(hWnd);
			if (p != NULL)
			{
				if (p->ResultMsg[0] != L'\0')
				{
					MessageBoxW(hWnd, p->ResultMsg, L"GeoIP Update",
						(wParam > 0) ? MB_ICONINFORMATION : MB_ICONWARNING);
				}
				Free(p);
			}
			return 0;
		}

	case WM_COMMAND:
		{
			int id = LOWORD(wParam);
			int code = HIWORD(wParam);
			if (id == ST_IDC_GEOIP_CODES && code == EN_CHANGE)
			{
				StUpdateGeoIpStatusText(hWnd);
				return 0;
			}
			if (id == ST_IDC_DOMAINS_IMPORT)
			{
				StAppendTextFileToEdit(hWnd, ST_IDC_DOMAINS);
				return 0;
			}
			if (id == ST_IDC_DOMAINS_CLEAR)
			{
				SetDlgItemTextW(hWnd, ST_IDC_DOMAINS, L"");
				return 0;
			}
			if (id == ST_IDC_IPS_IMPORT)
			{
				StAppendTextFileToEdit(hWnd, ST_IDC_IPS);
				return 0;
			}
			if (id == ST_IDC_IPS_CLEAR)
			{
				SetDlgItemTextW(hWnd, ST_IDC_IPS, L"");
				return 0;
			}
			if (id == ST_IDC_GEOIP_IMPORT)
			{
				StImportGeoIpZoneFile(hWnd);
				return 0;
			}
			if (id == ST_IDC_GEOIP_DOWNLOAD && ctx != NULL && !ctx->Downloading)
			{
				wchar_t *codes_w = StGetControlTextW(hWnd, ST_IDC_GEOIP_CODES);
				wchar_t *url_w = StGetControlTextW(hWnd, ST_IDC_GEOIP_URL);
				ST_GEOIP_DL_PARAM *p = ZeroMalloc(sizeof(ST_GEOIP_DL_PARAM));
				LIST *parsed;
				THREAD *th;

				p->hWnd = hWnd;
				UniToUtf8((BYTE *)p->Countries, sizeof(p->Countries), codes_w);
				UniToUtf8((BYTE *)p->UrlTemplate, sizeof(p->UrlTemplate), url_w);
				Free(codes_w);
				Free(url_w);

				parsed = SplitTunnelParseCountryCodes(p->Countries);
				if (LIST_NUM(parsed) == 0)
				{
					SplitTunnelFreeStringList(parsed);
					Free(p);
					MessageBoxW(hWnd, L"Enter at least one 2-letter country code (for example: IR, DE, US).",
						L"GeoIP Update", MB_ICONINFORMATION);
					return 0;
				}
				SplitTunnelFreeStringList(parsed);

				ctx->Downloading = true;
				EnableWindow(GetDlgItem(hWnd, ST_IDC_GEOIP_DOWNLOAD), FALSE);
				SetDlgItemTextW(hWnd, ST_IDC_GEOIP_DOWNLOAD, L"Downloading...");
				SetDlgItemTextW(hWnd, ST_IDC_GEOIP_STATUS, L"Downloading GeoIP CIDR lists...");

				th = NewThread(StGeoIpDownloadThread, p);
				if (th != NULL)
				{
					ReleaseThread(th);
				}
				return 0;
			}
			if (id == ST_IDC_OPEN_FOLDER)
			{
				wchar_t dir[SPLIT_TUNNEL_MAX_PATH_LEN];
				if (SplitTunnelGetBaseDirW(dir, sizeof(dir)))
				{
					ShellExecuteW(hWnd, L"open", dir, NULL, NULL, SW_SHOWNORMAL);
				}
				return 0;
			}
			if (id == ST_IDC_SAVE && ctx != NULL)
			{
				SPLIT_TUNNEL_RULES *compiled;
				wchar_t msg[512];

				StSaveDialogToConfig(hWnd, ctx->Config);
				if (!SplitTunnelSaveConfig(ctx->Config))
				{
					MessageBoxW(hWnd,
						L"Failed to save split_tunnel.ini.\nTry running SoftEther VPN Client Manager as Administrator.",
						L"Split Tunneling", MB_ICONERROR);
					return 0;
				}

				compiled = SplitTunnelCompileRules(ctx->Config);
				UniFormat(msg, sizeof(msg),
					L"Settings saved!\n\n"
					L"Status: %s\n"
					L"Mode: %s\n"
					L"Domains: %u\n"
					L"IPv4 CIDRs: %u (aggregated from %u)\n"
					L"GeoIP files loaded: %u (%u raw CIDRs)\n\n"
					L"Changes apply automatically within ~2 seconds if connected.\n"
					L"(When switching between Exclude and Include modes, disconnect & reconnect once.)",
					ctx->Config->Enabled ? L"Enabled" : L"Disabled",
					(ctx->Config->Mode == SPLIT_TUNNEL_MODE_INCLUDE) ? L"Include (Only VPN)" : L"Exclude (Bypass VPN)",
					compiled->NumDomains,
					compiled->NumCidr4,
					compiled->RawCidr4Count,
					compiled->GeoIpFileCount,
					compiled->GeoIpRawCidrCount);
				SplitTunnelFreeRules(compiled);

				MessageBoxW(hWnd, msg, L"Split Tunneling", MB_ICONINFORMATION);
				ctx->Saved = true;
				ctx->Closed = true;
				DestroyWindow(hWnd);
				return 0;
			}
			if (id == ST_IDC_CANCEL && ctx != NULL)
			{
				ctx->Closed = true;
				DestroyWindow(hWnd);
				return 0;
			}
			break;
		}

	case WM_CLOSE:
		if (ctx != NULL)
		{
			ctx->Closed = true;
		}
		DestroyWindow(hWnd);
		return 0;

	case WM_DESTROY:
		if (ctx != NULL)
		{
			if (ctx->hFont != NULL)
			{
				DeleteObject(ctx->hFont);
				ctx->hFont = NULL;
			}
			if (ctx->hBoldFont != NULL)
			{
				DeleteObject(ctx->hBoldFont);
				ctx->hBoldFont = NULL;
			}
			ctx->Closed = true;
		}
		return 0;
	}

	return DefWindowProcW(hWnd, msg, wParam, lParam);
}

void SplitTunnelShowDialog(void *parent_hwnd)
{
	static bool class_registered = false;
	const wchar_t *cls_name = L"SoftEtherSplitTunnelDlgClass";
	HWND hParent = (HWND)parent_hwnd;
	HWND hDlg;
	ST_DLG_CTX ctx;
	RECT pr;
	int win_w = 620, win_h = 562;
	int x = CW_USEDEFAULT, y = CW_USEDEFAULT;
	bool parent_was_enabled = false;
	MSG msg;

	if (!class_registered)
	{
		WNDCLASSEXW wc;
		Zero(&wc, sizeof(wc));
		wc.cbSize = sizeof(wc);
		wc.lpfnWndProc = StDialogWndProc;
		wc.hInstance = GetModuleHandleW(NULL);
		wc.hCursor = LoadCursorW(NULL, MAKEINTRESOURCEW(32512)); // IDC_ARROW
		wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
		wc.lpszClassName = cls_name;
		RegisterClassExW(&wc);
		class_registered = true;
	}

	Zero(&ctx, sizeof(ctx));
	ctx.Config = SplitTunnelNewConfig();
	SplitTunnelLoadConfig(ctx.Config);

	if (hParent != NULL && IsWindow(hParent) && GetWindowRect(hParent, &pr))
	{
		x = pr.left + ((pr.right - pr.left) - win_w) / 2;
		y = pr.top + ((pr.bottom - pr.top) - win_h) / 2;
		if (x < 0) x = 20;
		if (y < 0) y = 20;
		parent_was_enabled = (IsWindowEnabled(hParent) != FALSE);
		if (parent_was_enabled)
		{
			EnableWindow(hParent, FALSE);
		}
	}

	hDlg = CreateWindowExW(
		WS_EX_DLGMODALFRAME,
		cls_name,
		L"Split Tunneling (Bypass / Include Rules)",
		WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
		x, y, win_w, win_h,
		hParent, NULL, GetModuleHandleW(NULL), &ctx);

	if (hDlg == NULL)
	{
		if (parent_was_enabled)
		{
			EnableWindow(hParent, TRUE);
		}
		SplitTunnelFreeConfig(ctx.Config);
		return;
	}

	while (!ctx.Closed && IsWindow(hDlg))
	{
		BOOL gm = GetMessageW(&msg, NULL, 0, 0);
		if (gm <= 0)
		{
			if (gm == 0)
			{
				PostQuitMessage((int)msg.wParam);
			}
			break;
		}
		if (!IsDialogMessageW(hDlg, &msg))
		{
			TranslateMessage(&msg);
			DispatchMessageW(&msg);
		}
	}

	if (parent_was_enabled && hParent != NULL && IsWindow(hParent))
	{
		EnableWindow(hParent, TRUE);
		SetForegroundWindow(hParent);
	}
	SplitTunnelFreeConfig(ctx.Config);
}

// Insert "Split Tunneling (Bypass)..." into the main vpncmgr menu bar right after Tools -> CMD_TRAFFIC (40090)
void SplitTunnelInstallMainMenu(void *hmenu)
{
	HMENU hRoot = (HMENU)hmenu;
	int top_count, i;
	if (hRoot == NULL)
	{
		return;
	}
	top_count = GetMenuItemCount(hRoot);
	for (i = 0; i < top_count; i++)
	{
		HMENU hSub = GetSubMenu(hRoot, i);
		if (hSub != NULL)
		{
			int sub_count = GetMenuItemCount(hSub);
			int j;
			for (j = 0; j < sub_count; j++)
			{
				UINT item_id = GetMenuItemID(hSub, j);
				if (item_id == 40090) // CMD_TRAFFIC
				{
					InsertMenuW(hSub, j + 1, MF_BYPOSITION | MF_STRING | MF_ENABLED,
						CMD_SPLIT_TUNNEL, L"Split &Tunneling (Bypass)...");
					return;
				}
			}
		}
	}
	// Fallback: append to root menu if CMD_TRAFFIC wasn't found
	AppendMenuW(hRoot, MF_STRING | MF_ENABLED, CMD_SPLIT_TUNNEL, L"Split &Tunneling (Bypass)...");
}

#endif // OS_WIN32
