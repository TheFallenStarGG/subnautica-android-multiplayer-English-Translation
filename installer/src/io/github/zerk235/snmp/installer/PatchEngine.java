package io.github.zerk235.snmp.installer;

import android.content.Context;
import android.content.pm.*;
import android.os.Build;
import android.os.StatFs;
import android.net.Uri;
import org.json.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

final class PatchEngine {
    static final String GAME = "com.unknownworlds.subnautica";
    static final String GAME_VERSION = "1.22.83811";
    static final String ASSETS_SPLIT = "base_assets";
    static final String ASSETS_MISSING = "The game's asset pack is missing. Tap \"Restore asset pack\"";
    static final String PREPARED_ASSETS_MISSING = "The prepared package has no Subnautica assets";
    static final int PLAN_SCHEMA = 2;
    static final long MIB = 1024L * 1024;
    static final String EXPERIMENTAL_NOTICE = "This version is not officially supported by the mod. "
        + "Even after checks, crashes, sync errors and world corruption are possible. "
        + "We do not guarantee the mod or your progress on this version.";
    private static volatile InstalledAssets installedAssets;
    final Context context;
    final File prepared, staging;
    PatchEngine(Context context) {
        this.context = context.getApplicationContext();
        prepared = new File(context.getFilesDir(), "prepared");
        staging = new File(context.getFilesDir(), "preparing");
    }

    JSONObject payload() throws Exception {
        return new JSONObject(new String(ApkPatcher.readSmall(context.getAssets().open("mod.json"), 65536), StandardCharsets.UTF_8));
    }

    PackageInfo installed() throws Exception {
        try {
            PackageInfo info=context.getPackageManager().getPackageInfo(GAME, PackageManager.GET_SIGNING_CERTIFICATES);
            return installedHere(info,android.os.Process.myUid()/100000)?info:null;
        }
        catch (PackageManager.NameNotFoundException e) { return null; }
    }
    static boolean installedHere(PackageInfo info,int user) {
        return info!=null && info.applicationInfo!=null
            && (info.applicationInfo.flags & ApplicationInfo.FLAG_INSTALLED)!=0
            && info.applicationInfo.uid/100000==user;
    }
    PackageInfo retained() throws Exception {
        try { return context.getPackageManager().getPackageInfo(GAME,PackageManager.GET_SIGNING_CERTIFICATES|PackageManager.MATCH_UNINSTALLED_PACKAGES); }
        catch(PackageManager.NameNotFoundException error) { return null; }
    }

    static String certificate(PackageInfo info) throws Exception {
        if (info == null || info.signingInfo == null || info.signingInfo.hasMultipleSigners())
            throw new IOException("Could not determine the game's single signature");
        Signature[] signatures = info.signingInfo.getApkContentsSigners();
        if (signatures == null || signatures.length != 1) throw new IOException("Unsupported game signature");
        return ApkPatcher.hex(MessageDigest.getInstance("SHA-256").digest(signatures[0].toByteArray()));
    }

    private static boolean hasAssetSplit(PackageInfo game) {
        return game.splitNames != null && Arrays.asList(game.splitNames).contains(ASSETS_SPLIT);
    }

    private static final class InstalledAssets {
        final String path;
        final long updatedAt;
        final boolean embedded;
        InstalledAssets(String path, long updatedAt, boolean embedded) {
            this.path = path;
            this.updatedAt = updatedAt;
            this.embedded = embedded;
        }
    }

    static boolean hasAssets(PackageInfo game) throws IOException {
        if (game == null || game.applicationInfo == null) return false;
        if (hasAssetSplit(game)) return true;
        String path = game.applicationInfo.sourceDir;
        if (path == null) return false;
        InstalledAssets cached = installedAssets;
        if (cached != null && cached.path.equals(path) && cached.updatedAt == game.lastUpdateTime)
            return cached.embedded;
        boolean embedded = ApkPatcher.hasEmbeddedAssets(new File(path));
        installedAssets = new InstalledAssets(path, game.lastUpdateTime, embedded);
        return embedded;
    }

    static void requirePreparedAssets(Set<String> splits, File base) throws IOException {
        if (!splits.contains(ASSETS_SPLIT) && !ApkPatcher.hasEmbeddedAssets(base))
            throw new IOException(PREPARED_ASSETS_MISSING);
    }

    void requireAssetsRecovery(PackageInfo game, LocalSigner signer) throws Exception {
        if (game == null || !GAME_VERSION.equals(game.versionName) || hasAssets(game))
            throw new IOException("Asset pack restore is not needed or not supported for this game");
        if (!certificate(game).equals(signer.fingerprint()))
            throw new IOException("The installer key does not match the game's signature. Asset restore is blocked");
    }

    File prepareAssetsRecovery(Uri source, File input, File signed, ApkPatcher.Progress progress) throws Exception {
        if (source == null || !"content".equals(source.getScheme())) throw new IOException("Choose a local asset APK");
        LocalSigner signer = new LocalSigner();
        PackageInfo game = installed();
        requireAssetsRecovery(game, signer);
        if (new StatFs(context.getFilesDir().getPath()).getAvailableBytes() < 7L * 1024 * MIB)
            throw new IOException("Copying, signing and installing assets needs about 7 GiB of free space");
        try (InputStream in = context.getContentResolver().openInputStream(source);
             FileOutputStream out = new FileOutputStream(input)) {
            if (in == null) throw new IOException("Could not open the asset pack");
            byte[] buffer = new byte[1024 * 1024]; long total = 0; int n;
            while ((n = in.read(buffer)) != -1) {
                total += n;
                if (total > 2300 * MIB) throw new IOException("The asset pack is too large");
                out.write(buffer, 0, n);
            }
        }
        ApkIdentity assets = ApkIdentity.read(input);
        if (!GAME.equals(assets.packageName) || !ASSETS_SPLIT.equals(assets.split) || assets.versionCode != game.getLongVersionCode())
            throw new IOException("Choose split_base_assets.apk from your installed Subnautica version");
        progress.update("Signing the asset pack — please wait", 0, 0);
        signer.sign(input, signed);
        PackageInfo current = installed();
        requireAssetsRecovery(current, signer);
        if (current.getLongVersionCode() != assets.versionCode || !current.applicationInfo.sourceDir.equals(game.applicationInfo.sourceDir))
            throw new IOException("The installed game changed. Restore the assets again");
        File base = new File(current.applicationInfo.sourceDir);
        signer.verify(base);
        return base;
    }

    void prepare(ApkPatcher.Progress progress) throws Exception {
        prepare(progress, null, -1);
    }

    void prepare(ApkPatcher.Progress progress, String acceptedVersion, long acceptedCode) throws Exception {
        if (!Arrays.asList(Build.SUPPORTED_ABIS).contains("arm64-v8a")) throw new IOException("An Android ARM64 phone is required");
        PackageInfo game = installed();
        if (game == null) throw new IOException("First install your own copy of Subnautica " + GAME_VERSION);
        boolean experimental = !GAME_VERSION.equals(game.versionName);
        if (experimental && (acceptedVersion == null || !acceptedVersion.equals(game.versionName)
                || acceptedCode != game.getLongVersionCode()))
            throw new IOException("Supported game: " + GAME_VERSION + "; installed: " + game.versionName);
        File base = new File(game.applicationInfo.sourceDir);
        if (!base.isFile() || !base.canRead()) throw new IOException("Android did not allow reading the installed APK");
        if (!hasAssetSplit(game) && !ApkPatcher.hasEmbeddedAssets(base)) throw new IOException(ASSETS_MISSING);
        String sourceCert = certificate(game);
        LocalSigner signer = new LocalSigner();
        boolean full = !sourceCert.equals(signer.fingerprint());
        JSONObject modInfo = payload();
        byte[] mod = ApkPatcher.readSmall(context.getAssets().open("libsnmod.so"), 16 * 1024 * 1024);
        String modSha = ApkPatcher.hex(MessageDigest.getInstance("SHA-256").digest(mod));
        if (!modSha.equals(modInfo.getString("sha256"))) throw new IOException("The mod library in the installer is damaged");
        ApkPatcher.requireElf(mod);
        List<File> sources = new ArrayList<>(); sources.add(base);
        if (game.applicationInfo.splitSourceDirs != null)
            for (String path : game.applicationInfo.splitSourceDirs) sources.add(new File(path));
        if (sources.size() > 32) throw new IOException("Too many game APK files");
        long total = 0, largest = 0;
        for (File file : sources) {
            if (!file.isFile() || !file.canRead()) throw new IOException("Android did not allow reading the installed APK");
            total = Math.addExact(total, file.length()); largest = Math.max(largest, file.length());
        }
        verifyExperimentalRuntime(sources, progress);
        if (new StatFs(context.getFilesDir().getPath()).getAvailableBytes() < total + largest + 512 * MIB)
            throw new IOException("Not enough free space. About this much more is needed: " + ((total + largest + 512*MIB)/MIB) + " MiB");
        removeOwnTree(staging); if (!staging.mkdir()) throw new IOException("Could not create the working folder");
        boolean success = false;
        try {
            JSONArray apks = new JSONArray();
            Set<String> splitNames = new HashSet<>();
            for (int i = 0; i < sources.size(); i++) {
                File source = sources.get(i);
                String name = i == 0 ? "base.apk" : "split_" + i + ".apk";
                File unsigned = new File(staging, "unsigned.apk");
                File signed = new File(staging, name);
                progress.update(i == 0 ? "Adding the mod" : "Preparing assets " + i + "/" + (sources.size()-1), 0, source.length());
                if (i > 0 && !full) {
                    copySplit(source, signed, progress);
                    signer.verify(signed);
                } else {
                    ApkPatcher.rewrite(source, unsigned, i == 0 ? mod : null, progress);
                    progress.update("Signing " + (i+1) + "/" + sources.size() + " — please wait", 0, 0);
                    signer.sign(unsigned, signed);
                    if (!unsigned.delete()) throw new IOException("Could not delete the temporary APK");
                }
                ApkIdentity archive = ApkIdentity.read(signed);
                if (!GAME.equals(archive.packageName) || archive.versionCode != game.getLongVersionCode()
                        || (i == 0 && !Objects.equals(game.versionName, archive.versionName))) throw new IOException("Prepared APK metadata does not match the game");
                String split = archive.split;
                if ((i == 0 && split != null) || (i != 0 && (split == null || !splitNames.add(split))))
                    throw new IOException("Invalid split APK set");
                apks.put(new JSONObject().put("name", name).put("size", signed.length()).put("sha256", ApkPatcher.sha256(signed)));
            }
            requirePreparedAssets(splitNames, new File(staging, "base.apk"));
            PackageInfo current = installed();
            if (current == null || current.getLongVersionCode() != game.getLongVersionCode()
                    || !certificate(current).equals(sourceCert) || !Objects.equals(current.applicationInfo.sourceDir, game.applicationInfo.sourceDir))
                throw new IOException("The installed game changed. Prepare again");
            JSONObject plan = new JSONObject().put("schema", PLAN_SCHEMA).put("package", GAME).put("version", game.versionName)
                .put("experimental", experimental)
                .put("versionCode", game.getLongVersionCode()).put("full", full).put("buildId", modInfo.getString("buildId"))
                .put("cert", signer.fingerprint()).put("apks", apks);
            write(new File(staging, "plan.json"), plan.toString(2).getBytes(StandardCharsets.UTF_8));
            File previous = new File(context.getFilesDir(), "prepared-previous");
            removeOwnTree(previous);
            if (prepared.exists() && !prepared.renameTo(previous)) throw new IOException("Could not keep the previous package");
            if (!staging.renameTo(prepared)) {
                if (previous.exists()) previous.renameTo(prepared);
                throw new IOException("Could not finish preparation");
            }
            success = true;
            removeOwnTree(previous);
        } finally { if (!success) removeOwnTree(staging); }
    }

    static void verifyExperimentalRuntime(List<File> sources, ApkPatcher.Progress progress) throws Exception {
        Map<String, String> expected = new LinkedHashMap<>();
        expected.put("lib/arm64-v8a/libil2cpp.so", "a01b429902d5925fdcbe29a5347fcac9385a7091073aaf23a6c2970318d9afec");
        expected.put("lib/arm64-v8a/libunity.so", "5ed97268e53cf925f6e852e3eccf7cc388396da7fa96a7e6a5848ac05ea27bb3");
        expected.put("assets/bin/Data/Managed/Metadata/global-metadata.dat", "ecb4822463643a94056469372ce0a10afa60e6322f145c8bb97849427c5b5d1d");
        progress.update("Checking engine compatibility", 0, 0);
        Set<String> found = new HashSet<>();
        List<String> mismatched = new ArrayList<>();
        byte[] buffer = new byte[1024 * 1024];
        for (File source : sources) {
            try (ZipFile apk = new ZipFile(source)) {
                for (Map.Entry<String, String> file : expected.entrySet()) {
                    ZipEntry entry = apk.getEntry(file.getKey());
                    if (entry == null) continue;
                    if (!found.add(file.getKey()) || entry.getSize() <= 0 || entry.getSize() > 256 * MIB)
                        throw new IOException("Unsupported engine file set");
                    MessageDigest digest = MessageDigest.getInstance("SHA-256");
                    try (InputStream in = apk.getInputStream(entry)) {
                        long size = 0;
                        for (int n; (n = in.read(buffer)) != -1;) {
                            size += n;
                            if (size > entry.getSize()) throw new IOException("Damaged game engine file");
                            digest.update(buffer, 0, n);
                        }
                    }
                    String actual = ApkPatcher.hex(digest.digest());
                    if (!file.getValue().equals(actual)) mismatched.add(file.getKey() + " " + actual);
                }
            }
        }
        if (!mismatched.isEmpty()) throw new IOException("This version’s engine differs. Send these values: " + String.join("; ", mismatched));
        if (found.size() != expected.size()) throw new IOException("The APK lacks files needed for the engine compatibility check");
    }

    private static void copySplit(File source, File target, ApkPatcher.Progress progress) throws IOException {
        try (InputStream in = new FileInputStream(source); FileOutputStream out = new FileOutputStream(target)) {
            byte[] buffer = new byte[1024 * 1024];
            long done = 0, size = source.length();
            for (int n; (n = in.read(buffer)) != -1;) {
                out.write(buffer, 0, n);
                done += n;
                progress.update("Copying game assets", done, size);
            }
            out.getFD().sync();
        }
    }

    JSONObject plan() throws Exception {
        File file = new File(prepared, "plan.json");
        if (!file.isFile()) return null;
        JSONObject plan = new JSONObject(new String(ApkPatcher.readSmall(new FileInputStream(file), 65536), StandardCharsets.UTF_8));
        if (plan.getInt("schema") != PLAN_SCHEMA || !GAME.equals(plan.getString("package"))
                || (!GAME_VERSION.equals(plan.getString("version")) && !plan.optBoolean("experimental")))
            throw new IOException("The package is outdated. Prepare it again");
        if (!payload().getString("buildId").equals(plan.getString("buildId")))
            throw new IOException("The mod was updated. Tap \"Prepare mod\"");
        return plan;
    }

    static boolean matchesVersion(PackageInfo game, JSONObject plan) throws JSONException {
        return game != null && plan != null && game.getLongVersionCode() == plan.getLong("versionCode")
            && Objects.equals(game.versionName, plan.getString("version"));
    }

    static String targetIdentity(String version, long versionCode, String cert) {
        return version + ":" + versionCode + ":" + cert;
    }

    static String targetIdentity(JSONObject plan) throws JSONException {
        return targetIdentity(plan.getString("version"), plan.getLong("versionCode"), plan.getString("cert"));
    }

    String installBlocker(JSONObject plan) throws Exception {
        if (plan == null) return "Prepare the mod first";
        PackageInfo current = installed();
        if (current == null) {
            PackageInfo other=retained();
            if(other!=null && !certificate(other).equals(plan.getString("cert")))
                return "Subnautica is missing from this profile, but its package remains in another Android profile or clone with a different signature. Installing a new signature is blocked. Do not delete other profiles or their worlds: first bring the existing game back to this profile and restore a world backup.";
            return plan.getBoolean("full") ? null : "The game must be installed: this package only contains an update";
        }
        if (!hasAssets(current)) return ASSETS_MISSING;
        if (!matchesVersion(current, plan))
            return "The installed game version changed. Prepare the mod again";
        if (!certificate(current).equals(plan.getString("cert")))
            return "Installing requires replacing the game. Choose how on the Install tab.";
        return null;
    }

    String removalBlocker(JSONObject plan) throws Exception {
        PackageInfo game=installed();
        if (game == null) return "Subnautica is not in the current Android profile.";
        if (plan == null) return "First tap \"Prepare game\" on the Install tab.";
        if (!matchesVersion(game, plan))
            return "The game version changed. Prepare the mod again.";
        if (certificate(game).equals(plan.getString("cert")))
            return "The game signature matches. Tap \"Install prepared mod\" on the Install tab.";
        if (!plan.getBoolean("full")) return "Prepare the game again to replace the signature.";
        if(new SaveManager(context).needsRestore()) return "Restore the previous world backup first";
        return null;
    }

    String removalIdentity() throws Exception {
        return removalIdentity(installed());
    }

    static String removalIdentity(PackageInfo info) throws Exception {
        if(info==null) throw new IOException("Game not found in this profile");
        return info.applicationInfo.uid+":"+info.getLongVersionCode()+":"+certificate(info)+":"+info.applicationInfo.sourceDir;
    }

    void verifyInstalled(JSONObject plan) throws Exception {
        PackageInfo info=installed();
        if(info==null || context.getPackageManager().getLaunchIntentForPackage(GAME)==null)
            throw new IOException("Game not found in this profile after install. Check restoring it from another Android profile");
        if(!matchesVersion(info, plan) || !certificate(info).equals(plan.getString("cert")))
            throw new IOException("Game signature or version after install does not match the prepared package");
        if (!hasAssetSplit(info) && !ApkPatcher.hasEmbeddedAssets(new File(info.applicationInfo.sourceDir)))
            throw new IOException("The installed game has no Subnautica assets");
        try(java.util.zip.ZipFile apk=new java.util.zip.ZipFile(info.applicationInfo.sourceDir)) {
            java.util.zip.ZipEntry entry=apk.getEntry(ApkPatcher.MAIN);
            if(entry==null) throw new IOException("The installed APK does not contain the mod library");
            byte[] library=ApkPatcher.readSmall(apk.getInputStream(entry),16*1024*1024);
            if(!ApkPatcher.hex(MessageDigest.getInstance("SHA-256").digest(library)).equals(payload().getString("sha256")))
                throw new IOException("The installed mod library SHA256 does not match the prepared build");
        }
    }

    void verifyAssetsInstalled(PackageInfo info) throws IOException {
        if (info == null || !hasAssetSplit(info)) throw new IOException("Android did not install the split_base_assets.apk asset pack");
    }

    List<File> verifyPlan(JSONObject plan, ApkPatcher.Progress progress) throws Exception {
        LocalSigner signer = new LocalSigner();
        if (!signer.fingerprint().equals(plan.getString("cert"))) throw new IOException("The signing key changed. Prepare the mod again");
        JSONArray entries = plan.getJSONArray("apks");
        if (entries.length() < 1 || entries.length() > 32)
            throw new IOException("Invalid APK list");
        List<File> files = new ArrayList<>(); Set<String> names = new HashSet<>(), splits = new HashSet<>();
        for (int i = 0; i < entries.length(); i++) {
            JSONObject entry = entries.getJSONObject(i); String name = entry.getString("name");
            if (!name.matches("base\\.apk|split_[0-9]+\\.apk") || !names.add(name) || (i == 0 && !name.equals("base.apk")))
                throw new IOException("Invalid APK name");
            File file = new File(prepared, name);
            progress.update("Checking APK " + (i+1) + "/" + entries.length(), 0, 0);
            if (file.length() != entry.getLong("size") || !ApkPatcher.sha256(file).equals(entry.getString("sha256")))
                throw new IOException("The prepared APK is damaged. Prepare the mod again");
            signer.verify(file); ApkIdentity info = ApkIdentity.read(file);
            if (!GAME.equals(info.packageName) || info.versionCode != plan.getLong("versionCode")
                    || (i == 0 && !plan.getString("version").equals(info.versionName)))
                throw new IOException("Wrong APK in the prepared package");
            if (i == 0 ? info.split != null : info.split == null || !splits.add(info.split))
                throw new IOException("Invalid split APK set");
            files.add(file);
        }
        requirePreparedAssets(splits, files.get(0));
        return files;
    }

    void removeOwnTree(File file) throws IOException {
        String parent = context.getFilesDir().getCanonicalPath() + File.separator;
        if (!file.getCanonicalPath().startsWith(parent)) throw new IOException("Invalid working folder");
        if (!file.exists()) return;
        File[] children = file.listFiles();
        if (children != null) for (File child : children) removeOwnTree(child);
        if (!file.delete()) throw new IOException("Could not delete temporary file " + file.getName());
    }

    static void write(File file, byte[] bytes) throws IOException {
        try (FileOutputStream out = new FileOutputStream(file)) { out.write(bytes); out.getFD().sync(); }
    }
}
