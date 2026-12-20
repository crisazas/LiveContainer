//
//  LCPrivacyProfileView.swift
//  LiveContainerSwiftUI
//
//  Per-container Privacy, Anti-Detect, Proxy & Stealth Configuration UI.
//

import SwiftUI

struct LCPrivacyProfileView: View {
    @ObservedObject var container: LCContainer
    let onSave: () -> Void

    @State private var portText: String = ""
    @State private var latText: String = ""
    @State private var lonText: String = ""
    @State private var idfvText: String = ""
    @State private var idfaText: String = ""
    @State private var isBatchUpdating: Bool = false
    @State private var initialProfileSnapshot: LCPrivacyProfile? = nil
    @State private var initialIdfvSnapshot: String? = nil
    @State private var initialSpoofIdfvSnapshot: Bool = true
    @State private var initialIsolateAppGroupSnapshot: Bool = true

    var body: some View {
        Form {
            Section {
                Toggle("Protección de privacidad", isOn: $container.privacyProfile.enabled)
                    .onChange(of: container.privacyProfile.enabled) { _ in onSave() }

                if container.privacyProfile.enabled {
                    Button {
                        randomizeAll()
                    } label: {
                        Label("Regenerar identidad completa", systemImage: "shuffle")
                    }
                }
            } footer: {
                Text("Todas las capas están activas por defecto y aisladas por contenedor. Cada cambio se aplica en el próximo inicio de la app.")
            }

            if container.privacyProfile.enabled {
                // MARK: - Device Profile
                Section {
                    Toggle("Perfil de dispositivo coherente", isOn: $container.privacyProfile.spoofDeviceProfile)
                        .onChange(of: container.privacyProfile.spoofDeviceProfile) { _ in onSave() }

                    if container.privacyProfile.spoofDeviceProfile {
                        Picker("Modelo iPhone", selection: $container.privacyProfile.devicePresetId) {
                            ForEach(LCDevicePreset.catalog) { preset in
                                Text("\(preset.displayName) (\(preset.id))").tag(preset.id)
                            }
                        }
                        .onChange(of: container.privacyProfile.devicePresetId) { _ in
                            if !isBatchUpdating { onSave() }
                        }

                        Picker("Versión de iOS", selection: $container.privacyProfile.systemVersion) {
                            ForEach(LCIOSVersionPreset.catalog) { ver in
                                if ver.id == "auto" {
                                    Text("Versión real del iPhone (Recomendado)").tag(ver.id)
                                } else {
                                    Text("iOS \(ver.id) (\(ver.buildVersion))").tag(ver.id)
                                }
                            }
                        }
                        .onChange(of: container.privacyProfile.systemVersion) { newVer in
                            if !isBatchUpdating {
                                let preset = LCIOSVersionPreset.find(newVer)
                                container.privacyProfile.applyIOSVersionPreset(preset)
                                onSave()
                            }
                        }

                        HStack {
                            Text("Nombre del dispositivo")
                            Spacer()
                            TextField("iPhone", text: $container.privacyProfile.deviceName)
                                .multilineTextAlignment(.trailing)
                                .onSubmit { onSave() }
                        }

                        HStack {
                            Text("GPU / CPU / RAM")
                            Spacer()
                            Text("\(container.privacyProfile.devicePreset.gpuName) · \(container.privacyProfile.devicePreset.cpuCount)c · \(container.privacyProfile.devicePreset.memoryGB)GB · \(container.privacyProfile.devicePreset.screenWidth)×\(container.privacyProfile.devicePreset.screenHeight)")
                                .font(.footnote)
                                .foregroundStyle(.gray)
                                .multilineTextAlignment(.trailing)
                        }

                        Toggle("Falsear uname / sysctl", isOn: $container.privacyProfile.spoofSysctlAndUname)
                            .onChange(of: container.privacyProfile.spoofSysctlAndUname) { _ in onSave() }

                        Toggle("Falsear MobileGestalt", isOn: $container.privacyProfile.spoofMobileGestalt)
                            .onChange(of: container.privacyProfile.spoofMobileGestalt) { _ in onSave() }

                        Toggle("Falsear Metal GPU", isOn: $container.privacyProfile.spoofMetalGPU)
                            .onChange(of: container.privacyProfile.spoofMetalGPU) { _ in onSave() }
                    }
                } header: {
                    Text("Dispositivo y Hardware")
                }

                // MARK: - Identifiers & Tracking
                Section {
                    Toggle("Falsear IDFV (Vendor ID)", isOn: $container.spoofIdentifierForVendor)
                        .onChange(of: container.spoofIdentifierForVendor) { _ in
                            if !isBatchUpdating {
                                if let idfv = container.spoofedIdentifier {
                                    idfvText = idfv
                                }
                                onSave()
                            }
                        }

                    if container.spoofIdentifierForVendor {
                        HStack {
                            Text("IDFV")
                            TextField("UUID", text: $idfvText)
                                .font(.footnote.monospaced())
                                .multilineTextAlignment(.trailing)
                                .onSubmit {
                                    if let uuid = UUID(uuidString: idfvText) {
                                        container.spoofedIdentifier = uuid.uuidString
                                        onSave()
                                    }
                                }
                        }
                    }

                    Toggle("Falsear IDFA", isOn: $container.privacyProfile.spoofIDFA)
                        .onChange(of: container.privacyProfile.spoofIDFA) { _ in onSave() }

                    if container.privacyProfile.spoofIDFA {
                        Picker("Modo IDFA", selection: $container.privacyProfile.idfaMode) {
                            ForEach(LCIDFAMode.allCases) { mode in
                                Text(mode.displayName).tag(mode)
                            }
                        }
                        .onChange(of: container.privacyProfile.idfaMode) { newMode in
                            if newMode == .spoofed && container.privacyProfile.denyATTTracking {
                                container.privacyProfile.denyATTTracking = false
                            }
                            onSave()
                        }

                        if container.privacyProfile.idfaMode == .spoofed {
                            HStack {
                                Text("IDFA UUID")
                                TextField("UUID", text: $idfaText)
                                    .font(.footnote.monospaced())
                                    .multilineTextAlignment(.trailing)
                                    .onSubmit {
                                        if let uuid = UUID(uuidString: idfaText) {
                                            container.privacyProfile.spoofedIDFA = uuid.uuidString
                                            onSave()
                                        }
                                    }
                            }
                        }
                    }

                    Toggle("Bloquear App Tracking (ATT)", isOn: $container.privacyProfile.denyATTTracking)
                        .onChange(of: container.privacyProfile.denyATTTracking) { _ in onSave() }
                } header: {
                    Text("Identificadores y Tracking")
                }

                // MARK: - Region, Locale & Timezone
                Section {
                    Toggle("Falsear Zona Horaria y Locale", isOn: $container.privacyProfile.spoofLocaleAndTimezone)
                        .onChange(of: container.privacyProfile.spoofLocaleAndTimezone) { _ in onSave() }

                    if container.privacyProfile.spoofLocaleAndTimezone {
                        Menu {
                            ForEach(LCRegionPreset.catalog) { region in
                                Button(region.displayName) {
                                    container.privacyProfile.applyRegionPreset(region)
                                    syncTextFields()
                                    onSave()
                                }
                            }
                        } label: {
                            HStack {
                                Text("Aplicar preset de región")
                                Spacer()
                                Text(container.privacyProfile.timezoneIdentifier)
                                    .foregroundStyle(.gray)
                            }
                        }

                        HStack {
                            Text("Timezone")
                            Spacer()
                            TextField("America/New_York", text: $container.privacyProfile.timezoneIdentifier)
                                .multilineTextAlignment(.trailing)
                                .textInputAutocapitalization(.never)
                                .disableAutocorrection(true)
                                .onSubmit { onSave() }
                        }

                        HStack {
                            Text("Locale")
                            Spacer()
                            TextField("en_US", text: $container.privacyProfile.localeIdentifier)
                                .multilineTextAlignment(.trailing)
                                .textInputAutocapitalization(.never)
                                .disableAutocorrection(true)
                                .onSubmit { onSave() }
                        }

                        HStack {
                            Text("Idioma (BCP-47)")
                            Spacer()
                            TextField("en-US", text: $container.privacyProfile.languageCode)
                                .multilineTextAlignment(.trailing)
                                .textInputAutocapitalization(.never)
                                .disableAutocorrection(true)
                                .onSubmit { onSave() }
                        }
                    }
                } header: {
                    Text("Región, Zona Horaria e Idioma")
                } footer: {
                    Text("Desactivado por defecto para coincidir con tu IP real sin proxy. Actívalo manualmente cuando uses un proxy en otro país.")
                }

                // MARK: - Privacy Firewall (Clipboard, GPS, TCC)
                Section {
                    Toggle("Aislar App Group del contenedor", isOn: $container.isolateAppGroup)
                        .onChange(of: container.isolateAppGroup) { _ in onSave() }

                    Toggle("Aislar portapapeles (UIPasteboard)", isOn: $container.privacyProfile.isolatePasteboard)
                        .onChange(of: container.privacyProfile.isolatePasteboard) { _ in onSave() }

                    Toggle("GPS sintético (CLLocation)", isOn: $container.privacyProfile.spoofLocation)
                        .onChange(of: container.privacyProfile.spoofLocation) { _ in onSave() }

                    if container.privacyProfile.spoofLocation {
                        HStack {
                            Text("Latitud")
                            Spacer()
                            TextField("40.7128", text: $latText)
                                .keyboardType(.numbersAndPunctuation)
                                .multilineTextAlignment(.trailing)
                                .onSubmit { commitCoordinates() }
                        }
                        HStack {
                            Text("Longitud")
                            Spacer()
                            TextField("-74.0060", text: $lonText)
                                .keyboardType(.numbersAndPunctuation)
                                .multilineTextAlignment(.trailing)
                                .onSubmit { commitCoordinates() }
                        }
                    }

                    Toggle("Firewall TCC (datos vacíos)", isOn: $container.privacyProfile.firewallTCC)
                        .onChange(of: container.privacyProfile.firewallTCC) { _ in onSave() }

                    if container.privacyProfile.firewallTCC {
                        Toggle("Simular permiso autorizado", isOn: $container.privacyProfile.tccFakeAuthorized)
                            .onChange(of: container.privacyProfile.tccFakeAuthorized) { _ in onSave() }
                    }
                } header: {
                    Text("Firewall de Privacidad")
                } footer: {
                    Text("Oculta portapapeles real, SSID Wi-Fi, operador, contactos, fotos, cámara/micrófono y calendario entregando respuestas vacías. GPS sintético está desactivado por defecto para coincidir con tu IP directa.")
                }

                // MARK: - Network & Proxy
                Section {
                    Toggle("Aislar almacenamiento WebKit (iOS 17+)", isOn: $container.privacyProfile.isolateWebDataStore)
                        .onChange(of: container.privacyProfile.isolateWebDataStore) { _ in onSave() }

                    if container.privacyProfile.isolateWebDataStore {
                        HStack {
                            Text("WebStore UUID")
                            Spacer()
                            Text(String(container.privacyProfile.webDataStoreUUID.prefix(13)) + "…")
                                .font(.footnote.monospaced())
                                .foregroundStyle(.gray)
                        }
                        Button {
                            let oldId = container.privacyProfile.webDataStoreUUID
                            container.privacyProfile.webDataStoreUUID = UUID().uuidString
                            onSave()
                            removeWebDataStoreSafely(oldId)
                        } label: {
                            Label("Rotar almacenamiento WebKit", systemImage: "arrow.triangle.2.circlepath")
                        }
                    }

                    Toggle("Proxy por contenedor", isOn: $container.privacyProfile.proxyEnabled)
                        .onChange(of: container.privacyProfile.proxyEnabled) { _ in onSave() }

                    if container.privacyProfile.proxyEnabled {
                        Picker("Protocolo", selection: $container.privacyProfile.proxyType) {
                            ForEach(LCProxyType.allCases) { ptype in
                                Text(ptype.displayName).tag(ptype)
                            }
                        }
                        .onChange(of: container.privacyProfile.proxyType) { _ in onSave() }

                        HStack {
                            Text("Host / IP")
                            Spacer()
                            TextField("127.0.0.1 o proxy.ejemplo.com", text: $container.privacyProfile.proxyHost)
                                .multilineTextAlignment(.trailing)
                                .textInputAutocapitalization(.never)
                                .disableAutocorrection(true)
                                .onSubmit { onSave() }
                        }

                        HStack {
                            Text("Puerto")
                            Spacer()
                            TextField("1080", text: $portText)
                                .keyboardType(.numberPad)
                                .multilineTextAlignment(.trailing)
                                .onSubmit { commitPort() }
                                .onChange(of: portText) { newVal in
                                    if let p = Int(newVal), p > 0, p <= 65535 {
                                        container.privacyProfile.proxyPort = p
                                    }
                                }
                        }

                        HStack {
                            Text("Usuario (opcional)")
                            Spacer()
                            TextField("Opcional", text: $container.privacyProfile.proxyUsername)
                                .multilineTextAlignment(.trailing)
                                .textInputAutocapitalization(.never)
                                .disableAutocorrection(true)
                                .onSubmit { onSave() }
                        }

                        HStack {
                            Text("Contraseña (opcional)")
                            Spacer()
                            SecureField("Opcional", text: $container.privacyProfile.proxyPassword)
                                .multilineTextAlignment(.trailing)
                                .onSubmit { onSave() }
                        }

                        Toggle("Kill-switch (bloquear si no hay proxy)", isOn: $container.privacyProfile.blockWithoutProxy)
                            .onChange(of: container.privacyProfile.blockWithoutProxy) { _ in onSave() }
                    }
                } header: {
                    Text("Red y Proxy (WKWebView + Nativo)")
                } footer: {
                    Text("En iOS 17+ enruta tanto WKWebView (WebKit.Networking) como NSURLSession y sockets TCP nativos por el proxy configurado. Si el host está vacío y Kill-switch está desactivado, usa conexión directa.")
                }

                // MARK: - WKWebView Anti-Fingerprint
                Section {
                    Toggle("Anti-fingerprint en WKWebView", isOn: $container.privacyProfile.antiFingerprintWebView)
                        .onChange(of: container.privacyProfile.antiFingerprintWebView) { _ in onSave() }

                    if container.privacyProfile.antiFingerprintWebView {
                        Toggle("Bloquear fugas WebRTC IP", isOn: $container.privacyProfile.blockWebRTCLeak)
                            .onChange(of: container.privacyProfile.blockWebRTCLeak) { _ in onSave() }

                        HStack {
                            Text("Semilla determinista")
                            Spacer()
                            Text(String(format: "0x%llX", container.privacyProfile.fingerprintSeed))
                                .font(.footnote.monospaced())
                                .foregroundStyle(.gray)
                        }
                    }
                } header: {
                    Text("Fingerprint Web (WKUserScript)")
                } footer: {
                    Text("Inyecta protección en DocumentStart para Canvas/WebGL/Audio, DOMRect, cuota de Storage, timezone/Intl y bloqueo de fugas WebRTC.")
                }

                // MARK: - Stealth Hardening
                Section {
                    Toggle("Ocultar LiveContainer y TweakLoader (dyld)", isOn: $container.privacyProfile.stealthHideLiveContainer)
                        .onChange(of: container.privacyProfile.stealthHideLiveContainer) { _ in onSave() }

                    Toggle("Enmascarar proceso, entorno y rutas", isOn: $container.privacyProfile.stealthProcessAndPaths)
                        .onChange(of: container.privacyProfile.stealthProcessAndPaths) { _ in onSave() }

                    Toggle("Simular entitlements y firma de la app", isOn: $container.privacyProfile.spoofEntitlementsAndSigning)
                        .onChange(of: container.privacyProfile.spoofEntitlementsAndSigning) { _ in onSave() }
                } header: {
                    Text("Stealth y Endurecimiento")
                } footer: {
                    Text("Intercepta proc_pidpath, proc_name, sysctl(KERN_PROC_PID), entorno, dladdr, csops y SecTask* in-process.")
                }
            }
        }
        .navigationTitle("Privacidad y Anti-Detect")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear {
            syncTextFields()
            initialProfileSnapshot = container.privacyProfile
            initialIdfvSnapshot = container.spoofedIdentifier
            initialSpoofIdfvSnapshot = container.spoofIdentifierForVendor
            initialIsolateAppGroupSnapshot = container.isolateAppGroup
        }
        .onDisappear {
            commitPort()
            commitCoordinates()
            commitIdentifiers()
            let changed = initialProfileSnapshot != container.privacyProfile ||
                initialIdfvSnapshot != container.spoofedIdentifier ||
                initialSpoofIdfvSnapshot != container.spoofIdentifierForVendor ||
                initialIsolateAppGroupSnapshot != container.isolateAppGroup
            if changed {
                onSave()
            }
        }
    }

    private func syncTextFields() {
        portText = "\(container.privacyProfile.proxyPort)"
        latText = String(format: "%.4f", container.privacyProfile.fakeLatitude)
        lonText = String(format: "%.4f", container.privacyProfile.fakeLongitude)
        idfvText = container.spoofedIdentifier ?? ""
        idfaText = container.privacyProfile.spoofedIDFA
    }

    private func commitPort() {
        if let p = Int(portText.trimmingCharacters(in: .whitespaces)), p > 0, p <= 65535 {
            container.privacyProfile.proxyPort = p
        } else {
            portText = "\(container.privacyProfile.proxyPort)"
        }
    }

    private func commitCoordinates() {
        if let lat = Double(latText.trimmingCharacters(in: .whitespaces)), lat >= -90, lat <= 90 {
            container.privacyProfile.fakeLatitude = lat
        }
        if let lon = Double(lonText.trimmingCharacters(in: .whitespaces)), lon >= -180, lon <= 180 {
            container.privacyProfile.fakeLongitude = lon
        }
    }

    private func commitIdentifiers() {
        let trimmedIdfv = idfvText.trimmingCharacters(in: .whitespacesAndNewlines)
        if let uuid = UUID(uuidString: trimmedIdfv) {
            container.spoofedIdentifier = uuid.uuidString
        }
        let trimmedIdfa = idfaText.trimmingCharacters(in: .whitespacesAndNewlines)
        if let uuid = UUID(uuidString: trimmedIdfa) {
            container.privacyProfile.spoofedIDFA = uuid.uuidString
        }
    }

    private func removeWebDataStoreSafely(_ uuidString: String) {
        LCPrivacyProfile.cleanupWebDataStoreFolder(uuidString: uuidString, containerURL: container.containerURL)
    }

    private func randomizeAll() {
        let oldWebId = container.privacyProfile.webDataStoreUUID
        isBatchUpdating = true
        container.privacyProfile.randomizeIdentity()
        container.spoofIdentifierForVendor = true
        container.spoofedIdentifier = UUID().uuidString
        syncTextFields()
        isBatchUpdating = false
        onSave()
        removeWebDataStoreSafely(oldWebId)
    }
}
