// SoftEther VPN Source Code - Developer Edition Master Branch
// Mayaqua Kernel
//
// SplitTunnelWin32Help.c
// Thin Win32 IP Helper wrappers kept inside Mayaqua (outside Cedar's private
// winpcap include path, which shadows the Windows SDK ntddndis.h).

#ifdef OS_WIN32

#include "MayaType.h"

#include "Memory.h"
#include "Network.h"

#include <iphlpapi.h>
#include <WS2tcpip.h>

// Resolve a Windows adapter friendly alias from its IPv4 interface index.
bool StWin32GetInterfaceAliasW(UINT if_index, wchar_t *out, UINT out_chars)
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

// Get the first non-loopback IPv4 DNS server configured on the given interface index.
bool StWin32GetAdapterDns4(UINT if_index, IP *out_dns)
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

#endif // OS_WIN32
