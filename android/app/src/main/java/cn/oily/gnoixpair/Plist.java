package cn.oily.gnoixpair;

import android.util.Base64;

import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import javax.xml.parsers.DocumentBuilderFactory;

/** Minimal XML plist encode/decode for lockdown messages and pair records. */
public final class Plist {
    private Plist() {}

    public static byte[] encode(Object value) {
        StringBuilder sb = new StringBuilder();
        sb.append("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
        sb.append("<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n");
        sb.append("<plist version=\"1.0\">\n");
        encodeValue(sb, value, 0);
        sb.append("</plist>\n");
        return sb.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static void indent(StringBuilder sb, int depth) {
        for (int i = 0; i < depth; i++) sb.append('\t');
    }

    private static String escape(String s) {
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }

    @SuppressWarnings("unchecked")
    private static void encodeValue(StringBuilder sb, Object value, int depth) {
        indent(sb, depth);
        if (value instanceof Map) {
            Map<String, Object> map = new TreeMap<>((Map<String, Object>) value);
            sb.append("<dict>\n");
            for (Map.Entry<String, Object> e : map.entrySet()) {
                indent(sb, depth + 1);
                sb.append("<key>").append(escape(e.getKey())).append("</key>\n");
                encodeValue(sb, e.getValue(), depth + 1);
            }
            indent(sb, depth);
            sb.append("</dict>\n");
        } else if (value instanceof List) {
            sb.append("<array>\n");
            for (Object item : (List<Object>) value) encodeValue(sb, item, depth + 1);
            indent(sb, depth);
            sb.append("</array>\n");
        } else if (value instanceof byte[]) {
            String b64 = Base64.encodeToString((byte[]) value, Base64.NO_WRAP);
            sb.append("<data>");
            for (int i = 0; i < b64.length(); i += 52) {
                if (i > 0) { sb.append('\n'); indent(sb, depth + 1); }
                sb.append(b64, i, Math.min(b64.length(), i + 52));
            }
            sb.append("</data>\n");
        } else if (value instanceof Boolean) {
            sb.append((Boolean) value ? "<true/>\n" : "<false/>\n");
        } else if (value instanceof Number) {
            sb.append("<integer>").append(value).append("</integer>\n");
        } else {
            sb.append("<string>").append(escape(String.valueOf(value))).append("</string>\n");
        }
    }

    public static Object decode(byte[] data) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setNamespaceAware(false);
        try { factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false); } catch (Exception ignored) {}
        Document doc = factory.newDocumentBuilder().parse(new ByteArrayInputStream(data));
        Element root = doc.getDocumentElement();
        NodeList children = root.getChildNodes();
        for (int i = 0; i < children.getLength(); i++) {
            Node n = children.item(i);
            if (n.getNodeType() == Node.ELEMENT_NODE) return decodeValue((Element) n);
        }
        throw new IllegalArgumentException("empty plist");
    }

    private static Object decodeValue(Element el) {
        String tag = el.getTagName();
        switch (tag) {
            case "dict": {
                Map<String, Object> map = new LinkedHashMap<>();
                NodeList children = el.getChildNodes();
                String key = null;
                for (int i = 0; i < children.getLength(); i++) {
                    Node n = children.item(i);
                    if (n.getNodeType() != Node.ELEMENT_NODE) continue;
                    Element child = (Element) n;
                    if (child.getTagName().equals("key")) {
                        key = child.getTextContent();
                    } else if (key != null) {
                        map.put(key, decodeValue(child));
                        key = null;
                    }
                }
                return map;
            }
            case "array": {
                List<Object> list = new ArrayList<>();
                NodeList children = el.getChildNodes();
                for (int i = 0; i < children.getLength(); i++) {
                    Node n = children.item(i);
                    if (n.getNodeType() == Node.ELEMENT_NODE) list.add(decodeValue((Element) n));
                }
                return list;
            }
            case "data":
                return Base64.decode(el.getTextContent().replaceAll("\\s", ""), Base64.DEFAULT);
            case "true":
                return Boolean.TRUE;
            case "false":
                return Boolean.FALSE;
            case "integer":
                try { return Long.parseLong(el.getTextContent().trim()); }
                catch (NumberFormatException e) { return 0L; }
            case "real":
                try { return Double.parseDouble(el.getTextContent().trim()); }
                catch (NumberFormatException e) { return 0.0; }
            default:
                return el.getTextContent();
        }
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> asDict(Object value) {
        if (value instanceof Map) return (Map<String, Object>) value;
        return new LinkedHashMap<>();
    }

    public static String asString(Object value) {
        return value instanceof String ? (String) value : "";
    }
}
