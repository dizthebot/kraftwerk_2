// Strings in several encodings and scripts, and data that is not text.
#include <stdint.h>
__attribute__((used)) const char ascii[] = "plain ascii text";
__attribute__((used)) const char german[] = "Grüße aus München";
__attribute__((used)) const char russian[] = "Сервер временно недоступен";
__attribute__((used)) const char chinese[] = "请稍后重试。";
__attribute__((used)) const char korean[] = "계정의 캐시 항목이 만료되었습니다.";
__attribute__((used)) const uint16_t wide_ascii[] = u"wide ascii text";
__attribute__((used)) const uint16_t wide_german[] = u"Größenänderung läuft";
__attribute__((used)) const uint16_t wide_chinese[] = u"这个网吧无法使用该游戏";
// Not text: rising code points (a table), a repeated pair, ASCII read as
// UTF-16 at an even offset ("Unit"), Latin Extended-B noise.
__attribute__((used)) const uint16_t table[] = {0xac00, 0xac04, 0xac08, 0xac0c, 0xac10, 0xac14, 0xac18, 0};
__attribute__((used)) const uint16_t repeat[] = {0xc2dc, 0xc000, 0xc2dc, 0xc000, 0xc2dc, 0xc000, 0xc2dc, 0};
__attribute__((used)) const char noise[] = "ȬW`H?";
