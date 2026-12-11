// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"html"
	"html/template"
	"regexp"
	"strings"
)

// renderMarkdown turns the small part of Markdown the privacy policy and terms of use use into HTML:
// headings, paragraphs, "- " lists, tables, **bold**, `code` and [links](https://...). Everything else is
// shown as text. All text is escaped, so a policy file can't add scripts to the page.
func renderMarkdown(src string) template.HTML {
	var out strings.Builder
	lines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	var para []string
	flush := func() {
		if len(para) > 0 {
			out.WriteString("<p>" + inline(strings.Join(para, " ")) + "</p>\n")
			para = nil
		}
	}
	for i := 0; i < len(lines); i++ {
		line := strings.TrimRight(lines[i], " \t")
		trimmed := strings.TrimSpace(line)
		switch {
		case trimmed == "":
			flush()
		case strings.HasPrefix(trimmed, "<!--"):
			flush()
			for !strings.Contains(lines[i], "-->") && i+1 < len(lines) {
				i++
			}
		case strings.HasPrefix(trimmed, "#"):
			flush()
			level := len(trimmed) - len(strings.TrimLeft(trimmed, "#"))
			level = min(max(level, 1), 4)
			tag := string(rune('0' + level))
			out.WriteString("<h" + tag + ">" + inline(strings.TrimSpace(trimmed[level:])) + "</h" + tag + ">\n")
		case strings.HasPrefix(trimmed, "- "):
			flush()
			out.WriteString("<ul>\n")
			for i < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[i]), "- ") {
				item := strings.TrimSpace(lines[i])[2:]
				for i+1 < len(lines) && strings.HasPrefix(lines[i+1], "  ") && strings.TrimSpace(lines[i+1]) != "" &&
					!strings.HasPrefix(strings.TrimSpace(lines[i+1]), "- ") {
					i++
					item += " " + strings.TrimSpace(lines[i])
				}
				out.WriteString("<li>" + inline(item) + "</li>\n")
				i++
			}
			i--
			out.WriteString("</ul>\n")
		case strings.HasPrefix(trimmed, "|"):
			flush()
			out.WriteString("<table>\n")
			row := 0
			for i < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[i]), "|") {
				cells := strings.Split(strings.Trim(strings.TrimSpace(lines[i]), "|"), "|")
				if row == 1 && strings.Trim(strings.Join(cells, ""), "-: ") == "" {
					i++
					row++
					continue
				}
				tag := "td"
				if row == 0 {
					tag = "th"
				}
				out.WriteString("<tr>")
				for _, c := range cells {
					out.WriteString("<" + tag + ">" + inline(strings.TrimSpace(c)) + "</" + tag + ">")
				}
				out.WriteString("</tr>\n")
				i++
				row++
			}
			i--
			out.WriteString("</table>\n")
		default:
			para = append(para, trimmed)
		}
	}
	flush()
	return template.HTML(out.String())
}

var (
	mdCode = regexp.MustCompile("`([^`]+)`")
	mdBold = regexp.MustCompile(`\*\*([^*]+)\*\*`)
	mdLink = regexp.MustCompile(`\[([^\]]+)\]\(((?:https://|/)[^)\s"]*)\)`)
)

// inline escapes text, then turns **bold**, `code` and links into HTML.
func inline(text string) string {
	s := html.EscapeString(text)
	s = mdCode.ReplaceAllString(s, "<code>$1</code>")
	s = mdBold.ReplaceAllString(s, "<strong>$1</strong>")
	return mdLink.ReplaceAllString(s, `<a href="$2">$1</a>`)
}
