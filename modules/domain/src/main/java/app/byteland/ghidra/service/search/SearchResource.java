package app.byteland.ghidra.service.search;

/** One bounded search hit: address, matched text snippet, and match/code-unit length. */
public record SearchResource(String kind, String address, String snippet, int length) {}
