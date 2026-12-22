from __future__ import annotations

import json

import pytest

from probegoblin.modules import _fingerprints, _retire
from probegoblin.modules._banners import named_version, read_banners
from tests.conftest import FIXTURES

BANNERS = FIXTURES / "js" / "banners"


def read(name):
    return [(b.npm, b.version) for b in read_banners((BANNERS / name).read_text("utf-8"))]


@pytest.mark.parametrize(
    ("name", "npm", "version"),
    [
        ("bootbox-5.5.2.min.js", "bootbox", "5.5.2"),  # bootbox.js 5.5.2
        ("bootbox-4.4.0.js", "bootbox", "4.4.0"),  # bootbox.js [v4.4.0]
        ("bootbox-5.5.2.js", "bootbox", "5.5.2"),  # version: 5.5.2
        ("bootbox-6.0.0.min.js", "bootbox", "6.0.0"),  # @version: 6.0.0
        ("magnific-popup-1.1.0.min.js", "magnific-popup", "1.1.0"),  # - v1.1.0 - 2016-02-20
        ("owl.carousel-2.3.4.min.js", "owl.carousel", "2.3.4"),  # Owl Carousel v2.3.4
        ("clipboard-2.0.6.min.js", "clipboard", "2.0.6"),  # clipboard.js v2.0.6
        ("typeahead-0.11.1.min.js", "typeahead.js", "0.11.1"),  # typeahead.js 0.11.1
        ("inputmask-5.0.3.min.js", "inputmask", "5.0.3"),  # a path, then Version: 5.0.3
    ],
)
def test_real_banner_formats(name, npm, version):
    assert read(name) == [(npm, version)]


@pytest.mark.parametrize("name", ["lodash-4.17.15.min.js", "lodash-4.17.15.js"])
def test_lodash_banner_gives_no_version(name):
    # It names Underscore.js 1.8.3, the version Lodash was based on.
    assert read(name) == []


def test_no_banner_no_version():
    assert read("slick-1.8.1.min.js") == []


@pytest.mark.parametrize(
    "comment",
    [
        "/*! jquery.widget.js\n * Requires jQuery v1.7 or later */",
        "/*! Requires jQuery v1.7 */",
        "/*! Shiny Tabs for jQuery 1.7 */",
        "/*! widget.js\n * Includes Sizzle.js 2.3.4\n * Based on Bootstrap v3.3.7 */",
        '/*! widget.js\n * Licensed under the Apache License,\n * Version 2.0 (the "License"); */',
        "/*! widget.js\n * GNU General Public License\n * Version 3.0 */",
        "/*! Build 2024.10.02 */",
        "/*! main.js 4.2.0 */",
        "/* a normal comment about version 1.2.3 of the API */",
        "/*! For license information please see main.js.LICENSE.txt */",
    ],
)
def test_versions_that_belong_to_something_else(comment):
    assert read_banners(comment + "\n!function(){}();") == []


def test_banners_inside_a_bundle():
    bundle = (
        'var a=1;/*! Magnific Popup - v1.1.0 - 2016-02-20 */b();x="*/*;q=0.8";'
        "/**\n * @license\n * Owl Carousel v2.3.4\n */c();/* bootbox.js 5.5.2 */"
    )
    found = {(b.npm, b.version) for b in read_banners(bundle)}
    # The last one is an ordinary comment inside code, not a banner a build tool kept.
    assert found == {("magnific-popup", "1.1.0"), ("owl.carousel", "2.3.4")}


def test_a_library_without_a_mapping_is_named_but_never_guessed():
    (banner,) = read_banners("/*! Fizzbuzz Slider v2.0.1 */")
    assert (banner.npm, banner.display, banner.version) == (None, "Fizzbuzz Slider", "2.0.1")


def test_banner_evidence_is_a_line_grep_finds():
    for name in ("bootbox-5.5.2.js", "inputmask-5.0.3.min.js", "typeahead-0.11.1.min.js"):
        text = (BANNERS / name).read_text("utf-8")
        for banner in read_banners(text):
            assert banner.version in banner.evidence
            assert any(banner.evidence in line for line in text.splitlines())


def test_new_names_map_to_their_npm_packages():
    package = _fingerprints.wappalyzer_package
    assert package("OWL Carousel", "2.3.4") == ("owl.carousel", "Owl Carousel")
    assert package("Twitter typeahead.js", "")[0] == "typeahead.js"
    assert package("Lightbox", "2.11.3")[0] == "lightbox2"
    assert package("amCharts", "4.10.40")[0] == "@amcharts/amcharts4"
    for name in ("Bootstrap Table", "iCheck", "Selectize", "Isotope", "Masonry"):
        assert package(name, "1.0.0")[0], name


# RetireJS patterns


def test_every_bundled_retirejs_pattern_compiles():
    data = json.loads(_retire.datafiles.bundled("retirejs/jsrepository.json").read_text("utf-8"))
    assert _retire.uncompiled(data) == []


def test_the_lodash_pattern_with_a_lookbehind_works():
    code = 'var T;x.VERSION="4.17.15",y="__lodash_hash_undefined__"'
    hits = [(h.npm, h.version) for h in _retire.scan_content("https://a.example/v.js", code)]
    assert ("lodash", "4.17.15") in hits
    short = 'x.VERSION="1.2",y="__lodash_hash_undefined__"'
    assert not _retire.scan_content("https://a.example/v.js", short)


def test_port_is_not_a_library_version():
    assert _retire.scan_url("https://app.example.com:8443/js/select2.min.js") == []
    (hit,) = _retire.scan_url("https://app.example.com:8443/4.0.3/js/select2.min.js")
    assert hit.version == "4.0.3"


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("js/slick-1.8.1.min.js", ("slick-carousel", "1.8.1")),
        ("js/jquery-ui-1.12.1.min.js", ("jquery-ui", "1.12.1")),
        ("js/jquery-3.6.0.slim.min.js", ("jquery", "3.6.0")),
        ("js/jquery.validate-1.19.3.min.js", ("jquery-validation", "1.19.3")),
        ("js/select2_4.0.13.min.js", ("select2", "4.0.13")),
        ("js/moment-timezone-0.5.31.js", ("moment-timezone", "0.5.31")),
        ("npm/bootstrap@4.6.2/dist/js/bootstrap.bundle.min.js", ("bootstrap", "4.6.2")),
        ("libs/bootbox.js/5.5.2/bootbox.min.js", ("bootbox", "5.5.2")),
        ("assets/3.2.1/js/bootstrap.js", None),  # the site's own version
        ("js/app-1.2.3.js", None),
        ("js/list-2.3.1.js", None),  # an everyday word
        ("js/slick.min.js?ver=9.9", None),
        ("js/bootstrap-4.min.js", None),  # not a full version
    ],
)
def test_version_in_a_file_name(path, expected):
    found = named_version(f"https://app.example.com/{path}")
    assert (found and (found[0], found[2])) == expected
