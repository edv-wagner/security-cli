import { yaml } from "@codemirror/lang-yaml";
import { EditorView } from "@codemirror/view";
import CodeMirror from "@uiw/react-codemirror";
import { useTheme } from "@/lib/theme";

function YamlEditorImpl({ value, onChange, readOnly, height = "420px", ariaLabel }: {
  value: string; onChange?: (v: string) => void; readOnly?: boolean; height?: string; ariaLabel?: string;
}) {
  const { dark } = useTheme();
  return (
    <div className="overflow-hidden rounded-md border" aria-label={ariaLabel}>
      <CodeMirror value={value} height={height} theme={dark ? "dark" : "light"} editable={!readOnly} readOnly={readOnly}
        extensions={[yaml(), EditorView.lineWrapping]} onChange={onChange}
        basicSetup={{ lineNumbers: true, foldGutter: true, highlightActiveLine: !readOnly, autocompletion: false }} />
    </div>
  );
}

export default YamlEditorImpl;
