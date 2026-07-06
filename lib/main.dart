import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:file_picker/file_picker.dart';
import 'package:crypto/crypto.dart';
import 'package:exif/exif.dart';

void main() {
  runApp(const ForensicApp());
}

class ForensicApp extends StatelessWidget {
  const ForensicApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'MetaTrack Pro',
      theme: ThemeData(
        brightness: Brightness.dark,
        primaryColor: Colors.blueGrey,
        scaffoldBackgroundColor: const Color(0xFF121212),
      ),
      home: const AnalyzerScreen(),
    );
  }
}

// ==========================================
// THE BRAIN: Zero-Trust Forensic Engine
// ==========================================
class ForensicEngine {
  static final List<String> images = ['jpg', 'jpeg', 'png', 'tiff', 'gif', 'bmp', 'webp', 'dng', 'cr2', 'nef', 'arw', 'orf', 'rw2'];
  static final List<String> dangerous = ['exe', 'bat', 'sh', 'apk', 'dll', 'vbs', 'ps1', 'js', 'bin', 'msi', 'dex', 'class'];
  static final List<String> archives = ['zip', 'rar', '7z', 'tar', 'gz', 'bz2', 'iso'];

  // Helper for unknown files
  static String _fallbackCategory(String ext) {
    if (images.contains(ext)) return 'Image File';
    if (dangerous.contains(ext)) return 'Executable / Script';
    if (archives.contains(ext)) return 'Archive / Compressed';
    return 'Document / Media / Binary';
  }

  static Future<Map<String, String>> analyze(PlatformFile file, Uint8List bytes, String ext) async {
    Map<String, String> results = {};
    
    // 1. Core Cryptography
    results['SHA-256 Hash'] = sha256.convert(bytes).toString();

    // 2. Hex Signature Extraction
    int headerLimit = bytes.length < 16 ? bytes.length : 16;
    String hexSig = bytes.take(headerLimit).map((b) => b.toRadixString(16).padLeft(2, '0')).join('').toUpperCase();
    results['Raw Hex Header'] = hexSig;

    // 3. Text Extraction (Limited to 50kb for speed)
    int chunkSize = bytes.length < 50000 ? bytes.length : 50000; 
    List<int> scanBytes = [...bytes.take(chunkSize)];
    if (bytes.length > chunkSize) scanBytes.addAll(bytes.skip(bytes.length - chunkSize));
    String rawText = String.fromCharCodes(scanBytes);

    // 4. ZERO-TRUST IDENTITY ROUTING
    // We determine category and danger based ONLY on Magic Bytes.
    String trueIdentity = 'Unknown Binary Data';
    String trueCategory = _fallbackCategory(ext);
    String? securityWarning;
    String? spoofWarning;

    if (hexSig.startsWith('25504446')) {
      // ---> PDF DOCUMENT
      trueIdentity = 'PDF Document';
      trueCategory = 'Document';
      if (ext != 'pdf') spoofWarning = 'SPOOF DETECTED: File claims to be .$ext, but hex proves it is a PDF.';
      
      var creatorMatch = RegExp(r'/Creator\s*\((.*?)\)').firstMatch(rawText);
      if (creatorMatch != null) results['PDF Creator'] = creatorMatch.group(1) ?? '';
      
    } else if (hexSig.startsWith('504B0304')) {
      // ---> ZIP CONTAINER (Could be ZIP, APK, or DOCX)
      if (rawText.contains('AndroidManifest.xml') || rawText.contains('classes.dex')) {
        trueIdentity = 'Android App Package (APK)';
        trueCategory = 'Executable / Script';
        securityWarning = 'CRITICAL WARNING: Hidden Android Executable detected. High malware risk.';
        if (ext != 'apk') spoofWarning = 'CRITICAL SPOOF: This is an Android App (APK) disguised as a .$ext!';
      } else if (rawText.contains('word/document.xml')) {
        trueIdentity = 'Microsoft Word (DOCX)';
        trueCategory = 'Document';
        if (ext != 'docx' && ext != 'zip') spoofWarning = 'SPOOF DETECTED: Hidden Word Document disguised as .$ext!';
      } else {
        trueIdentity = 'Standard ZIP Archive';
        trueCategory = 'Archive / Compressed';
        securityWarning = 'Caution: Archives can contain hidden or malicious payloads.';
        if (!archives.contains(ext) && ext != 'apk' && ext != 'docx') {
          spoofWarning = 'SPOOF DETECTED: Hidden ZIP Archive disguised as a .$ext!';
        }
      }
      
    } else if (hexSig.startsWith('4D5A')) {
      // ---> WINDOWS EXECUTABLE
      trueIdentity = 'Windows Executable (EXE/DLL)';
      trueCategory = 'Executable / Script';
      securityWarning = 'CRITICAL WARNING: Windows Executable detected. Treat with extreme caution.';
      if (ext != 'exe' && ext != 'dll') spoofWarning = 'CRITICAL SPOOF: Windows Program disguised as a .$ext!';
      
      var httpMatch = RegExp(r'https?://[a-zA-Z0-9\-\.]+\.[a-zA-Z]{2,}').firstMatch(rawText);
      if (httpMatch != null) results['Embedded Web Link'] = httpMatch.group(0) ?? '';
      
    } else if (hexSig.startsWith('89504E47')) {
      trueIdentity = 'PNG Image';
      trueCategory = 'Image File';
      if (ext != 'png') spoofWarning = 'SPOOF DETECTED: Image file disguised as .$ext!';
    } else if (hexSig.startsWith('FFD8FF')) {
      trueIdentity = 'JPEG Image';
      trueCategory = 'Image File';
      if (ext != 'jpg' && ext != 'jpeg') spoofWarning = 'SPOOF DETECTED: Image file disguised as .$ext!';
    } else {
      // Fallback for unknown hex codes: use the extension to guess the threat level
      if (trueCategory == 'Executable / Script') {
        securityWarning = 'CRITICAL WARNING: This file claims to be an executable script.';
      } else if (trueCategory == 'Archive / Compressed') {
        securityWarning = 'Caution: Archives can contain hidden payloads.';
      }
    }

    results['True File Identity'] = trueIdentity;

    // Package the system warnings securely into the map for the UI to extract
    results['__CATEGORY__'] = trueCategory;
    if (securityWarning != null) results['__SECURITY__'] = securityWarning;
    if (spoofWarning != null) results['__SPOOF__'] = spoofWarning;

    // 5. EXIF Layer (If Image)
    if (images.contains(ext) || trueCategory == 'Image File') {
      try {
        var exif = await readExifFromBytes(bytes);
        if (exif.isNotEmpty) {
          results['--- EXIF DATA START ---'] = '-------------------------';
          exif.forEach((k, v) => results[k] = v.toString());
        }
      } catch (_) {}
    }

    return results;
  }
}

// ==========================================
// THE UI: Clean and Focused Screen
// ==========================================
class AnalyzerScreen extends StatefulWidget {
  const AnalyzerScreen({super.key});
  @override
  State<AnalyzerScreen> createState() => _AnalyzerScreenState();
}

class _AnalyzerScreenState extends State<AnalyzerScreen> {
  bool _isProcessing = false;
  PlatformFile? _selectedFile;
  Map<String, String> _extractedData = {};
  
  String _fileCategory = '';
  String? _securityWarning;
  String? _spoofWarning;

  void _resetHome() {
    setState(() {
      _selectedFile = null;
      _extractedData.clear();
      _fileCategory = '';
      _securityWarning = null;
      _spoofWarning = null;
    });
  }

  Future<void> _pickAndAnalyzeFile() async {
    if (_isProcessing) return;
    setState(() => _isProcessing = true);

    try {
      FilePickerResult? result = await FilePicker.platform.pickFiles(withData: true);
      if (result == null || result.files.single.bytes == null) return;

      _resetHome(); 
      await Future.delayed(const Duration(milliseconds: 100)); 

      PlatformFile file = result.files.single;
      String ext = file.extension?.toLowerCase() ?? '';
      
      Map<String, String> analysis = await ForensicEngine.analyze(file, file.bytes!, ext);

      if (mounted) {
        setState(() {
          _selectedFile = file;
          
          // Securely extract the Zero-Trust variables from the Engine
          _fileCategory = analysis['__CATEGORY__'] ?? 'Unknown';
          _securityWarning = analysis['__SECURITY__'];
          _spoofWarning = analysis['__SPOOF__'];
          
          // Clean the map so the system variables don't print in the UI list
          analysis.removeWhere((key, value) => key.startsWith('__'));
          _extractedData = analysis;
        });
      }
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Error: $e'), backgroundColor: Colors.red));
      }
    } finally {
      if (mounted) setState(() => _isProcessing = false);
    }
  }

  void _copyReportToClipboard() {
    if (_selectedFile == null) return;
    
    StringBuffer report = StringBuffer();
    report.writeln('=== METATRACK FORENSIC REPORT ===');
    report.writeln('Generated: ${DateTime.now().toLocal()}');
    report.writeln('-----------------------------------');
    report.writeln('File Name: ${_selectedFile!.name}');
    report.writeln('Claimed Extension: .${_selectedFile!.extension ?? 'unknown'}');
    report.writeln('Size: ${(_selectedFile!.size / 1024).toStringAsFixed(2)} KB');
    report.writeln('True App Category: $_fileCategory');
    report.writeln('-----------------------------------');
    if (_spoofWarning != null) report.writeln('!! $_spoofWarning !!');
    if (_securityWarning != null) report.writeln('!! $_securityWarning !!');
    report.writeln('-----------------------------------');
    
    _extractedData.forEach((key, value) {
      report.writeln('$key: $value');
    });

    Clipboard.setData(ClipboardData(text: report.toString()));
    
    ScaffoldMessenger.of(context).showSnackBar(
      const SnackBar(content: Text('Forensic Report copied to clipboard!'), backgroundColor: Colors.green),
    );
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('MetaTrack Pro'),
        backgroundColor: Colors.black87,
        centerTitle: true,
        leading: _selectedFile != null
            ? IconButton(icon: const Icon(Icons.arrow_back), onPressed: _resetHome)
            : null,
        actions: [
          if (_selectedFile != null && !_isProcessing)
            IconButton(
              icon: const Icon(Icons.copy_all, color: Colors.cyanAccent),
              tooltip: 'Copy Full Report',
              onPressed: _copyReportToClipboard,
            ),
        ],
      ),
      body: Container(
        width: double.infinity,
        padding: const EdgeInsets.all(16.0),
        child: Column(
          mainAxisAlignment: _selectedFile == null ? MainAxisAlignment.center : MainAxisAlignment.start,
          children: [
            _isProcessing
                ? const Column(
                    children: [
                      CircularProgressIndicator(color: Colors.cyanAccent),
                      SizedBox(height: 16),
                      Text("Deep Scanning...", style: TextStyle(color: Colors.cyanAccent)),
                    ],
                  )
                : ElevatedButton.icon(
                    onPressed: _pickAndAnalyzeFile,
                    icon: const Icon(Icons.upload_file),
                    label: Text(_selectedFile == null ? 'Select File' : 'Select Another File'),
                    style: ElevatedButton.styleFrom(
                      padding: const EdgeInsets.symmetric(horizontal: 40, vertical: 20),
                      backgroundColor: Colors.blueGrey.shade700,
                      foregroundColor: Colors.white,
                    ),
                  ),
            
            const SizedBox(height: 20),
            
            if (!_isProcessing && _selectedFile != null)
              Expanded(
                child: ListView(
                  children: [
                    // DYNAMIC SPOOF BANNER
                    if (_spoofWarning != null)
                      _buildWarningBanner(_spoofWarning!, Colors.purpleAccent, Icons.fingerprint),
                    
                    // DYNAMIC SECURITY BANNER
                    if (_securityWarning != null)
                      _buildWarningBanner(_securityWarning!, _fileCategory == 'Executable / Script' ? Colors.redAccent : Colors.orangeAccent, Icons.warning_amber_rounded),

                    _buildSectionHeader('Surface Properties'),
                    _buildDataRow('Name', _selectedFile!.name),
                    _buildDataRow('Claimed Extension', '.${_selectedFile!.extension ?? 'unknown'}'),
                    _buildDataRow('App Category', _fileCategory),
                    _buildDataRow('Size', '${(_selectedFile!.size / 1024).toStringAsFixed(2)} KB'),
                    
                    const SizedBox(height: 10),
                    _buildSectionHeader('Forensic Extraction'),
                    ..._extractedData.entries.map((entry) => _buildDataRow(entry.key, entry.value)),
                  ],
                ),
              ),
            if (!_isProcessing && _selectedFile == null)
               const Text(
                  'Upload any file. MetaTrack will analyze raw hex signatures to reveal its true identity and hidden data.',
                  textAlign: TextAlign.center,
                  style: TextStyle(color: Colors.grey),
               ),
          ],
        ),
      ),
    );
  }

  Widget _buildWarningBanner(String text, Color color, IconData icon) {
    return Container(
      padding: const EdgeInsets.all(12),
      margin: const EdgeInsets.only(bottom: 10),
      decoration: BoxDecoration(
        color: color.withOpacity(0.2),
        border: Border.all(color: color, width: 2),
        borderRadius: BorderRadius.circular(8),
      ),
      child: Row(
        children: [
          Icon(icon, color: color, size: 32),
          const SizedBox(width: 12),
          Expanded(child: Text(text, style: const TextStyle(color: Colors.white, fontWeight: FontWeight.bold))),
        ],
      ),
    );
  }

  Widget _buildSectionHeader(String title) {
    return Padding(
      padding: const EdgeInsets.only(top: 16.0, bottom: 8.0),
      child: Text(title, style: const TextStyle(fontSize: 18, fontWeight: FontWeight.bold, color: Colors.cyanAccent)),
    );
  }

  Widget _buildDataRow(String label, String value) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 4.0),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Expanded(flex: 2, child: Text(label, style: const TextStyle(fontWeight: FontWeight.bold, color: Colors.grey))),
          Expanded(flex: 4, child: SelectableText(value, style: const TextStyle(color: Colors.white))),
        ],
      ),
    );
  }
}