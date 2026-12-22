/**
 * A timestamp from the server as date and time in the given locale. A value
 * that is not a date is returned as it is: a bad timestamp must not break
 * the page that shows it.
 */
export const formatTimestamp = (value: string, locale: string): string => {
    const date = new Date(value)
    if (Number.isNaN(date.getTime())) return value
    return new Intl.DateTimeFormat(locale, { dateStyle: 'medium', timeStyle: 'short' }).format(date)
}
