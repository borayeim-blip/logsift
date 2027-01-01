import io
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from logsift.cli import LogError, normalize_severity, parse_line, render, sift, timestamp


def data(text):
    return io.BytesIO(text.encode('utf-8'))


class ParseTests(unittest.TestCase):
    def test_severity_and_aliases(self):
        for raw, expected in [('warning','WARN'),('CRITICAL','FATAL'),('notice','INFO'),('err','ERROR'),('debug','DEBUG'),(1,'UNKNOWN')]:
            self.assertEqual(normalize_severity(raw),expected)

    def test_text_prefix(self):
        self.assertEqual(parse_line('ERROR: secret')[0], 'ERROR')
        self.assertEqual(parse_line('[WARN] secret')[0], 'WARN')
        self.assertEqual(parse_line('INFO user said ERROR')[0], 'INFO')
        self.assertEqual(parse_line('user said ERROR')[0], 'UNKNOWN')
        self.assertEqual(parse_line('ERRORING hello')[0], 'UNKNOWN')

    def test_text_timestamp(self):
        level, time, kind = parse_line('2027-01-01 09:05:00+07:00 [ERROR] raw')
        self.assertEqual((level,time,kind),('ERROR',timestamp('2027-01-01T02:05:00Z'),'text'))

    def test_json_priority(self):
        level,time,kind = parse_line('{"severity":"warn","level":"fatal","timestamp":"2027-01-01T09:00:00Z","time":"other","token":"secret"}')
        self.assertEqual((level,time,kind),('WARN',timestamp('2027-01-01T09:00:00Z'),'json'))

    def test_invalid_json(self):
        for raw in ('{"level":"INFO",}', '{"level":"INFO","level":"ERROR"}', '{"level":"INFO","x":NaN}', '{"x":1e9999}'):
            self.assertEqual(parse_line(raw),('UNKNOWN',None,'invalid_json'))

    def test_iso_validation(self):
        for raw in ('2027-01-01', '2027-01-01T10:00:00', '2027-02-30T00:00:00Z', '2027-01-01T00:00:00+01:99', '2027-01-01T00:00:00+25:00', 'bad', 12345):
            self.assertIsNone(timestamp(raw),raw)
        self.assertEqual(timestamp('2027-01-01T09:00:00',True),timestamp('2027-01-01T09:00:00Z'))
        self.assertEqual(timestamp('2027-01-01T16:00:00+07:00'),timestamp('2027-01-01T09:00:00Z'))

    def test_all_fraction_lengths_and_timezones(self):
        for length in range(1, 7):
            fraction = "123456"[:length]
            padded = fraction.ljust(6, "0")
            for suffix, normalized_suffix, utc_hour, utc_minute, assume_utc in (
                ("Z", "+00:00", 12, 0, False),
                ("+07:00", "+07:00", 5, 0, False),
                ("-05:30", "-05:30", 17, 30, False),
                ("", "", 12, 0, True),
            ):
                with self.subTest(length=length, suffix=suffix):
                    original = f"2027-01-01T12:00:00.{fraction}{suffix}"
                    expected_arg = f"2027-01-01T12:00:00.{padded}{normalized_suffix}"
                    # Exercise real parsing and assert the exact argument is
                    # compatible with Python 3.10's narrower parser.
                    with patch("logsift.cli.datetime", wraps=datetime) as spy:
                        actual = timestamp(original, assume_utc)
                        spy.fromisoformat.assert_called_once_with(expected_arg)
                    expected = datetime(2027, 1, 1, utc_hour, utc_minute, 0, int(padded), tzinfo=timezone.utc)
                    self.assertEqual(actual, expected)
                    self.assertEqual(parse_line(original + " INFO synthetic", assume_utc)[1], expected)

    def test_whole_second_no_fraction_normalization(self):
        with patch("logsift.cli.datetime", wraps=datetime) as spy:
            result = timestamp("2027-01-01T12:00:00Z")
            spy.fromisoformat.assert_called_once_with("2027-01-01T12:00:00+00:00")
        self.assertEqual(result, datetime(2027, 1, 1, 12, tzinfo=timezone.utc))


class FilteringTests(unittest.TestCase):
    fixture = '2027-01-01T08:59:00Z INFO RAW_MESSAGE\n2027-01-01T09:00:00Z WARN TOKEN_VALUE\n{"timestamp":"2027-01-01T16:15:00+07:00","level":"error","password":"PRIVATE_VALUE"}\n2027-01-01T10:00:00Z CRITICAL ANOTHER_SECRET\nDEBUG no timestamp\nunsupported line\n'

    def test_all_metadata_and_privacy(self):
        r = sift(data(self.fixture))
        self.assertEqual((r['scanned'],r['matched']), (6,6))
        self.assertEqual(r['matched_severities']['FATAL'],1)
        self.assertEqual(r['unknown_timestamp_lines'],2)
        for fmt in ('text','json'):
            result = render(r,fmt)
            for secret in ('RAW_MESSAGE','TOKEN_VALUE','PRIVATE_VALUE','ANOTHER_SECRET','password','2027-01-01','unsupported line'):
                self.assertNotIn(secret,result)

    def test_exact_and_minimum(self):
        r = sift(data(self.fixture),severity={'WARN','FATAL'})
        self.assertEqual([x['line'] for x in r['matches']],[2,4])
        r = sift(data(self.fixture),minimum='WARN')
        self.assertEqual([x['line'] for x in r['matches']],[2,3,4])
        self.assertEqual(sift(data(self.fixture),severity={'UNKNOWN'})['matched'],1)

    def test_time_boundaries_offsets(self):
        r = sift(data(self.fixture),since=timestamp('2027-01-01T09:00:00Z'),until=timestamp('2027-01-01T10:00:00Z'))
        self.assertEqual([x['line'] for x in r['matches']],[2,3])
        self.assertEqual(r['time_filter_missing'],2)

    def test_assume_utc(self):
        raw = '2027-01-01T09:10:00 INFO example\n'
        since = timestamp('2027-01-01T09:00:00Z')
        self.assertEqual(sift(data(raw),since=since)['matched'],0)
        self.assertEqual(sift(data(raw),since=since,assume_utc=True)['matched'],1)

    def test_row_and_scan_limits(self):
        r = sift(data(self.fixture),max_lines=4,limit=2)
        self.assertEqual(r['scanned'],4)
        self.assertEqual(r['matched'],4)
        self.assertEqual(len(r['matches']),2)
        self.assertTrue(r['scan_truncated'])
        self.assertTrue(r['rows_truncated'])
        self.assertEqual(r['matched_severities']['FATAL'],1)
        self.assertFalse(sift(data('INFO a\n'),max_lines=1)['scan_truncated'])

    def test_empty_and_final_line(self):
        self.assertEqual(sift(data(''))['scanned'],0)
        self.assertEqual(sift(data('INFO no newline'))['matched'],1)
        self.assertEqual(sift(data('INFO a\n'),limit=0)['matches'],[])

    def test_utf8_bom_and_crlf(self):
        r = sift(data('\ufeffINFO Khmer សួស្តី\r\nERROR line\r\n'))
        self.assertEqual(r['matched_severities']['INFO'],1)
        self.assertEqual(r['matched_severities']['ERROR'],1)

    def test_invalid_json_counts(self):
        r = sift(data('{"secret":"VALUE",}\nINFO ok\n'))
        self.assertEqual(r['invalid_json_lines'],1)
        self.assertEqual(r['scanned_severities']['UNKNOWN'],1)
        self.assertNotIn('VALUE',render(r,'json'))

    def test_line_byte_limits(self):
        with patch('logsift.cli.MAX_LINE_BYTES',5):
            with self.assertRaises(LogError):
                sift(data('very long line'))
        with patch('logsift.cli.MAX_TOTAL_BYTES',5):
            with self.assertRaises(LogError):
                sift(data('a\nb\nc\n'))
        with self.assertRaises(LogError):
            sift(io.BytesIO(b'\xff'))


class InstalledCLI(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.log = self.base / 'private.log'
        self.log.write_text(FilteringTests.fixture, encoding='utf-8')

    def tearDown(self):
        self.tmp.cleanup()

    def invoke(self,*args,input=None):
        return subprocess.run([sys.executable,'-m','logsift',*map(str,args)],cwd=self.base,input=input,text=True,capture_output=True,timeout=20)

    def test_version(self):
        self.assertEqual(self.invoke('--version').stdout.strip(),'0.1.0')

    def test_cli_filters(self):
        r = self.invoke(self.log,'--min-severity','warn','--format','json','--limit','0')
        self.assertEqual(r.returncode,0,r.stderr)
        result=json.loads(r.stdout)
        self.assertEqual(result['matched'],3)
        self.assertEqual(result['matches'],[])
        self.assertNotIn('PRIVATE_VALUE',r.stdout)

    def test_cli_stdin(self):
        r=self.invoke('-','--severity','ERROR',input='INFO one\nERROR TWO_SECRET\n')
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertIn('Matched: 1',r.stdout)
        self.assertNotIn('TWO_SECRET',r.stdout)

    def test_invalid_cli_inputs(self):
        for args in (('--min-severity','UNKNOWN'),('--from','bad'),('--from','2027-01-01T10:00:00Z','--until','2027-01-01T09:00:00Z'),('--limit','-1'),('--max-lines','200001')):
            self.assertEqual(self.invoke(self.log,*args).returncode,2,args)

    def test_output_create_no_overwrite(self):
        dest=self.base/'report.json'
        r=self.invoke(self.log,'--format','json','-o',dest)
        self.assertEqual(r.returncode,0,r.stderr)
        original=dest.read_bytes()
        self.assertEqual(self.invoke(self.log,'-o',dest).returncode,2)
        self.assertEqual(dest.read_bytes(),original)
        source=self.log.read_bytes()
        self.assertEqual(self.invoke(self.log,'-o',self.log).returncode,2)
        self.assertEqual(self.log.read_bytes(),source)

    def test_bad_input_never_echoes_path(self):
        invalid=self.base/'private-secret-file.log'
        invalid.write_bytes(b'\xffSECRET')
        result=self.invoke(invalid)
        self.assertEqual(result.returncode,2)
        self.assertNotIn('SECRET',result.stderr)
        self.assertNotIn('private-secret-file',result.stderr)
        self.assertEqual(result.stdout,'')

    def test_symlink_rejected(self):
        link=self.base/'link.log'
        try:
            link.symlink_to(self.log)
        except (OSError,NotImplementedError):
            self.skipTest('Symlink permissions unavailable')
        self.assertEqual(self.invoke(link).returncode,2)

    def test_regular_file_only(self):
        self.assertEqual(self.invoke(self.base).returncode,2)
        self.assertEqual(self.invoke('//server/share/private.log').returncode,2)


if __name__ == '__main__':
    unittest.main()
