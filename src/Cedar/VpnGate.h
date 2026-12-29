// SoftEther VPN Source Code - Developer Edition Master Branch
// Cedar Communication Module
//
// VpnGate.h
// Open-source built-in "VPN Gate Public VPN Relay Servers" browser & connector
// for SoftEther VPN Client Manager (vpncmgr.exe) on Windows.

#ifndef VPNGATE_H
#define VPNGATE_H

#include "Mayaqua/MayaType.h"

#include "CedarType.h"

// Command IDs (outside PenCore resource.h _APS_NEXT_COMMAND_VALUE 40111)
#define CMD_VPNGATE_LIST		40151

// Default official VPN Gate public relay server CSV API
#define VPNGATE_DEFAULT_API_URL	"https://www.vpngate.net/api/iphone/"

#ifdef OS_WIN32
// Callback invoked by VpnGate dialog to create/update & connect a SoftEther SSL-VPN account
typedef bool (*VPNGATE_CONNECT_PROC)(void *parent_hwnd, const char *host, UINT port,
	const char *country_short, const char *ip);

// Callback invoked when clicking the "Split Tunneling..." shortcut button
typedef void (*VPNGATE_SPLIT_TUNNEL_PROC)(void *parent_hwnd);

void VpnGateShowDialog(void *parent_hwnd, VPNGATE_CONNECT_PROC connect_proc,
	VPNGATE_SPLIT_TUNNEL_PROC split_tunnel_proc);
void VpnGateInstallMainMenu(void *hmenu);
#endif // OS_WIN32

#endif // VPNGATE_H
