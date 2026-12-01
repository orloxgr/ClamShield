export const defenderServiceOptions = [
    { name: 'WdNisSvc', key: 'defenderKeepNetworkServiceStopped', label: 'settings.defender_network_service' },
    { name: 'WinDefend', key: 'defenderKeepAntivirusServiceStopped', label: 'settings.defender_antivirus_service' },
    { name: 'MDCoreSvc', key: 'defenderKeepCoreServiceStopped', label: 'settings.defender_core_service' }
] as const;
export const defenderServiceKeys = defenderServiceOptions.map(option => option.key);
