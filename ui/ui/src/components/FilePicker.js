import UploadIcon from "./UploadIcon";

export default function FilePicker({ file, setFile }) {
  return (
    <div className="file-picker-wrap">
      {!file && (
        <>
          <label className="file-picker-label">Select File</label>
          <label className="browse-btn" htmlFor="scan-file-input">
            <UploadIcon />
            <span>Browse</span>
          </label>
        </>
      )}
      <input
        id="scan-file-input"
        type="file"
        accept=".exe"
        onChange={(e) => setFile(e.target.files[0])}
        className="native-file-input"
      />
      {file && <p className="file-name">{file.name}</p>}
    </div>
  );
}