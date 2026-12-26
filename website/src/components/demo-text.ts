/** Keep server-rendered controls and the labels updated by browser scripts in sync. */
export function demoText(lang: string) {
  const chinese = lang === 'zh-CN';
  return (english: string, simplified: string) => chinese ? simplified : english;
}
