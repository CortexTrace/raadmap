<?xml version="1.0" encoding="UTF-8"?>
<!--
  RaadMap's stylesheet for its XML report.

  It turns the XML report RaadMap writes with -oX into one HTML page: the
  command that was run, then each address with what the scan learnt of it
  and a table of its ports, then the totals. Name it in a report with
  "raadmap ... -oX scan.xml" plus "-stylesheet raadmap.xsl" (a copy beside
  the report) or "-webxml" (the copy in the repository), or apply it yourself:

      xsltproc raadmap.xsl scan.xml > scan.html

  It is XSLT 1.0, which every common processor reads. Everything a scanned
  service said reaches the page as text, never as markup: the report holds
  it in attributes, and a value copied from an attribute is escaped by the
  processor. The page loads nothing from anywhere: it has no script, no
  image and no font of another site.

  Copyright 2026 CortexTrace

  Licensed under the Apache License, Version 2.0 (the "License");
  you may not use this file except in compliance with the License.
  You may obtain a copy of the License at

      http://www.apache.org/licenses/LICENSE-2.0

  Unless required by applicable law or agreed to in writing, software
  distributed under the License is distributed on an "AS IS" BASIS,
  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
  See the License for the specific language governing permissions and
  limitations under the License.
-->
<xsl:stylesheet version="1.0"
    xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
    xmlns:raad="https://github.com/CortexTrace/raadmap/xmlns/1"
    exclude-result-prefixes="raad">

  <xsl:output method="html" encoding="UTF-8" indent="yes"/>

  <!-- The page. -->
  <xsl:template match="/">
    <html lang="en">
      <head>
        <meta charset="UTF-8"/>
        <meta name="viewport" content="width=device-width, initial-scale=1"/>
        <title>RaadMap scan report</title>
        <style>
          body { font-family: system-ui, sans-serif; margin: 2rem auto; max-width: 70rem; padding: 0 1rem; color: #1c2430; background: #ffffff; line-height: 1.45; }
          h1 { font-size: 1.6rem; margin-bottom: 0.2rem; }
          h2 { font-size: 1.2rem; margin-top: 2.2rem; padding-bottom: 0.3rem; border-bottom: 2px solid #d5dbe3; }
          code, .mono { font-family: ui-monospace, monospace; font-size: 0.92em; }
          .command { background: #f3f5f8; padding: 0.6rem 0.8rem; border-radius: 4px; overflow-wrap: anywhere; }
          table { border-collapse: collapse; width: 100%; margin-top: 0.6rem; }
          th, td { text-align: left; padding: 0.35rem 0.6rem; border-bottom: 1px solid #e3e7ec; vertical-align: top; }
          th { background: #f3f5f8; font-weight: 600; }
          .open { color: #0b6b2f; font-weight: 600; }
          .closed { color: #6a7280; }
          .filtered { color: #8a5a00; }
          .up { color: #0b6b2f; font-weight: 600; }
          .down { color: #6a7280; }
          .facts { margin: 0.4rem 0; padding: 0; list-style: none; }
          .facts li { margin: 0.15rem 0; }
          .label { color: #55606e; }
          .detail { color: #3a4553; font-size: 0.93em; margin: 0.15rem 0; }
          .urgent { color: #a01818; font-weight: 600; }
          .caveat { background: #fff6dd; border-left: 4px solid #d9a400; padding: 0.5rem 0.8rem; margin: 0.6rem 0; }
          .quoted { background: #f3f5f8; padding: 0.3rem 0.5rem; overflow-wrap: anywhere; display: block; }
          footer { margin-top: 2.5rem; color: #55606e; font-size: 0.9em; }
        </style>
      </head>
      <body>
        <xsl:apply-templates select="nmaprun"/>
      </body>
    </html>
  </xsl:template>

  <!-- One scan: the heading, the hosts, the totals. -->
  <xsl:template match="nmaprun">
    <h1>RaadMap scan report</h1>
    <p>
      <span class="label">RaadMap </span><xsl:value-of select="@version"/>
      <span class="label">, started </span><xsl:value-of select="@startstr"/>
    </p>
    <p class="command mono"><xsl:value-of select="@args"/></p>
    <xsl:for-each select="scaninfo">
      <p>
        <span class="label">Ports tried on each address: </span>
        <xsl:value-of select="@numservices"/>
        <xsl:if test="string(@services)">
          <xsl:text> (</xsl:text><span class="mono"><xsl:value-of select="@services"/></span><xsl:text>)</xsl:text>
        </xsl:if>
        <span class="label">, by </span><xsl:value-of select="@protocol"/>
        <xsl:if test="@type != @protocol">
          <xsl:text> </xsl:text><xsl:value-of select="@type"/>
        </xsl:if>
        <span class="label"> scan</span>
      </p>
    </xsl:for-each>
    <xsl:apply-templates select="host"/>
    <xsl:apply-templates select="runstats"/>
    <footer>
      <p>Everything quoted from a service is that service's own words and is untrusted.
      A vulnerability listed here matched a product and version the service stated; no test confirmed it.</p>
    </footer>
  </xsl:template>

  <!-- One address. -->
  <xsl:template match="host">
    <h2>
      <xsl:value-of select="address/@addr"/>
      <xsl:for-each select="hostnames/hostname[@type='user']">
        <xsl:text> (</xsl:text><xsl:value-of select="@name"/><xsl:text>)</xsl:text>
      </xsl:for-each>
    </h2>
    <ul class="facts">
      <li>
        <span class="label">State: </span>
        <span class="{status/@state}"><xsl:value-of select="status/@state"/></span>
        <xsl:if test="string(status/@reason)">
          <xsl:text> (</xsl:text><xsl:value-of select="status/@reason"/><xsl:text>)</xsl:text>
        </xsl:if>
        <xsl:if test="raad:hostdetail/@latency_ms">
          <xsl:text>, </xsl:text><xsl:value-of select="raad:hostdetail/@latency_ms"/><xsl:text> ms median latency</xsl:text>
        </xsl:if>
      </li>
      <xsl:if test="raad:hostdetail/@unfinished = 'true'">
        <li class="urgent">Unfinished: the scan was stopped before it was done with this address.</li>
      </xsl:if>
      <xsl:if test="raad:hostdetail/raad:reverse_name">
        <li>
          <span class="label">Reverse names: </span>
          <xsl:call-template name="names"><xsl:with-param name="of" select="raad:hostdetail/raad:reverse_name"/></xsl:call-template>
        </li>
      </xsl:if>
      <li>
        <xsl:choose>
          <xsl:when test="raad:hostdetail/raad:udp"><span class="label">TCP ports: </span></xsl:when>
          <xsl:otherwise><span class="label">Ports: </span></xsl:otherwise>
        </xsl:choose>
        <xsl:value-of select="raad:hostdetail/@open"/><xsl:text> open, </xsl:text>
        <xsl:value-of select="raad:hostdetail/@closed"/><xsl:text> closed, </xsl:text>
        <xsl:value-of select="raad:hostdetail/@filtered"/><xsl:text> filtered</xsl:text>
        <xsl:if test="raad:hostdetail/@untested">
          <xsl:text>, </xsl:text><xsl:value-of select="raad:hostdetail/@untested"/><xsl:text> not tested</xsl:text>
        </xsl:if>
      </li>
      <xsl:for-each select="raad:hostdetail/raad:udp">
        <li>
          <span class="label">UDP ports: </span>
          <xsl:call-template name="udp-counts"/>
        </li>
      </xsl:for-each>
      <xsl:for-each select="raad:hostdetail/raad:answer_wait">
        <li>
          <span class="label">Answer wait: </span>
          <xsl:value-of select="@timeout_ms"/><xsl:text> ms for a shortened try (smoothed round trip </xsl:text>
          <xsl:value-of select="@smoothed_ms"/><xsl:text> ms, variance </xsl:text>
          <xsl:value-of select="@variance_ms"/><xsl:text> ms, from </xsl:text>
          <xsl:value-of select="@samples"/><xsl:text> answers).</xsl:text>
          <xsl:if test="/nmaprun/scaninfo[@protocol = 'tcp']">
            <xsl:text> A TCP try is shortened unless it is a port's last or part of a retry sample, which wait the whole timeout.</xsl:text>
          </xsl:if>
          <xsl:if test="/nmaprun/scaninfo[@protocol = 'udp']">
            <xsl:text> A UDP try waits the whole timeout unless --initial-rtt-timeout or --min-rtt-timeout was given, and even then the last try with each request does; a further try after a pause, made only to draw an error report the host held back, is shortened.</xsl:text>
          </xsl:if>
          <xsl:text> No port is taken to give no answer before one of its tries waited the whole timeout.</xsl:text>
        </li>
      </xsl:for-each>
      <xsl:if test="raad:hostdetail/raad:stated_os">
        <li>
          <span class="label">Operating system, as the services state it: </span>
          <xsl:call-template name="names"><xsl:with-param name="of" select="raad:hostdetail/raad:stated_os"/></xsl:call-template>
        </li>
      </xsl:if>
      <xsl:apply-templates select="raad:hostdetail/raad:neighbour"/>
    </ul>
    <xsl:if test="ports/port">
      <table>
        <tr><th>Port</th><th>State</th><th>Service</th><th>Product and version</th><th>Detail</th></tr>
        <xsl:apply-templates select="ports/port"/>
      </table>
    </xsl:if>
  </xsl:template>

  <!-- What local network discovery learnt of a device. -->
  <xsl:template match="raad:neighbour">
    <li>
      <span class="label">Hardware address: </span>
      <span class="mono"><xsl:value-of select="@hardware_address"/></span>
      <xsl:if test="string(@vendor)"><xsl:text> (</xsl:text><xsl:value-of select="@vendor"/><xsl:text>)</xsl:text></xsl:if>
      <xsl:if test="string(@interface)"><span class="label">, on </span><xsl:value-of select="@interface"/></xsl:if>
    </li>
    <xsl:if test="raad:device_name">
      <li>
        <span class="label">Names the device gives itself: </span>
        <xsl:call-template name="names"><xsl:with-param name="of" select="raad:device_name"/></xsl:call-template>
      </li>
    </xsl:if>
    <xsl:if test="string(@maker) or string(@model)">
      <li>
        <span class="label">Maker and model: </span>
        <xsl:value-of select="@maker"/><xsl:text> </xsl:text><xsl:value-of select="@model"/>
      </li>
    </xsl:if>
    <xsl:if test="raad:method">
      <li>
        <span class="label">Found by: </span>
        <xsl:call-template name="names"><xsl:with-param name="of" select="raad:method"/></xsl:call-template>
      </li>
    </xsl:if>
  </xsl:template>

  <!-- One port: a row of the table. -->
  <xsl:template match="port">
    <tr>
      <td class="mono"><xsl:value-of select="@portid"/><xsl:text>/</xsl:text><xsl:value-of select="@protocol"/></td>
      <td>
        <span class="{state/@state}"><xsl:value-of select="state/@state"/></span>
      </td>
      <td>
        <xsl:if test="service/@tunnel"><xsl:value-of select="service/@tunnel"/><xsl:text>/</xsl:text></xsl:if>
        <xsl:value-of select="service/@name"/>
        <xsl:if test="service/@method = 'table'"><xsl:text>?</xsl:text></xsl:if>
      </td>
      <td>
        <xsl:value-of select="service/@product"/>
        <xsl:if test="string(service/@version)"><xsl:text> </xsl:text><xsl:value-of select="service/@version"/></xsl:if>
        <xsl:if test="string(service/@extrainfo)"><xsl:text> (</xsl:text><xsl:value-of select="service/@extrainfo"/><xsl:text>)</xsl:text></xsl:if>
      </td>
      <td>
        <xsl:apply-templates select="raad:portdetail"/>
      </td>
    </tr>
  </xsl:template>

  <!-- RaadMap's own detail of a port. -->
  <xsl:template match="raad:portdetail">
    <xsl:if test="string(@reason)">
      <p class="detail"><span class="label">Reason: </span><xsl:value-of select="@reason"/></p>
    </xsl:if>
    <xsl:for-each select="raad:via">
      <p class="detail"><span class="label">Behind: </span><xsl:value-of select="@product"/><xsl:text> </xsl:text><xsl:value-of select="@version"/></p>
    </xsl:for-each>
    <xsl:for-each select="raad:tls">
      <p class="detail">
        <span class="label">TLS: </span><xsl:value-of select="@version"/><xsl:text>, </xsl:text><xsl:value-of select="@cipher_suite"/>
        <xsl:for-each select="raad:certificate">
          <span class="label">; certificate for </span><xsl:value-of select="@subject"/>
          <span class="label">, valid until </span><xsl:value-of select="@not_after"/>
          <xsl:if test="@expired = 'true'"><span class="urgent"> (expired)</span></xsl:if>
          <xsl:if test="@self_signed = 'true'"><xsl:text> (self-signed)</xsl:text></xsl:if>
        </xsl:for-each>
      </p>
    </xsl:for-each>
    <xsl:for-each select="raad:http">
      <p class="detail">
        <span class="label">HTTP: </span><xsl:text>status </xsl:text><xsl:value-of select="@status"/>
        <xsl:if test="string(@title)"><span class="label">, title </span><xsl:value-of select="@title"/></xsl:if>
        <xsl:if test="string(@location)"><span class="label">, redirects to </span><xsl:value-of select="@location"/></xsl:if>
      </p>
    </xsl:for-each>
    <xsl:if test="raad:cpe23">
      <p class="detail">
        <span class="label">Identifiers: </span>
        <span class="mono"><xsl:call-template name="names"><xsl:with-param name="of" select="raad:cpe23"/></xsl:call-template></span>
      </p>
    </xsl:if>
    <xsl:if test="raad:vulnerability">
      <p class="detail">
        <span class="label">Vulnerabilities that may apply (</span>
        <xsl:value-of select="@vulnerabilities_matched"/>
        <span class="label"> matched, none confirmed by a test):</span>
      </p>
      <xsl:for-each select="raad:vulnerability">
        <p class="detail">
          <span class="mono"><xsl:value-of select="@id"/></span><xsl:text> </xsl:text>
          <xsl:value-of select="@severity"/><xsl:text> </xsl:text><xsl:value-of select="@score"/>
          <xsl:if test="@known_exploited = 'true'"><span class="urgent"> known to be exploited</span></xsl:if>
          <xsl:if test="string(@scope)"><span class="label">; scope </span><xsl:value-of select="@scope"/></xsl:if>
          <xsl:if test="string(@condition)"><span class="label">; condition: </span><xsl:value-of select="@condition"/></xsl:if>
          <xsl:if test="string(@summary)"><xsl:text>. </xsl:text><xsl:value-of select="@summary"/></xsl:if>
        </p>
      </xsl:for-each>
    </xsl:if>
    <xsl:for-each select="raad:ruled_out">
      <p class="detail">
        <span class="label">Ruled out: </span><span class="mono"><xsl:value-of select="@id"/></span>
        <xsl:text> (</xsl:text><xsl:value-of select="@condition"/><xsl:text>; </xsl:text><xsl:value-of select="@ruled_out_by"/><xsl:text>)</xsl:text>
      </p>
    </xsl:for-each>
    <xsl:for-each select="raad:evidence">
      <p class="detail">
        <span class="label">Answer to the probe </span><xsl:value-of select="@probe"/>
        <span class="label">, quoted as received:</span>
        <code class="quoted"><xsl:value-of select="@data"/></code>
      </p>
    </xsl:for-each>
  </xsl:template>

  <!-- The totals and what can have left the results incomplete. -->
  <!-- The four counts of a raad:udp element, in words. -->
  <xsl:template name="udp-counts">
    <xsl:value-of select="@open"/><xsl:text> open, </xsl:text>
    <xsl:value-of select="@closed"/><xsl:text> closed, </xsl:text>
    <xsl:value-of select="@filtered"/><xsl:text> filtered, </xsl:text>
    <xsl:value-of select="@open_filtered"/><xsl:text> open|filtered</xsl:text>
  </xsl:template>

  <xsl:template match="runstats">
    <h2>Totals</h2>
    <p>
      <xsl:value-of select="hosts/@total"/>
      <xsl:choose>
        <xsl:when test="hosts/@total = 1"><xsl:text> address</xsl:text></xsl:when>
        <xsl:otherwise><xsl:text> addresses</xsl:text></xsl:otherwise>
      </xsl:choose>
      <xsl:text> scanned, </xsl:text><xsl:value-of select="hosts/@up"/><xsl:text> up: </xsl:text>
      <xsl:value-of select="raad:totals/@open"/><xsl:text> open, </xsl:text>
      <xsl:value-of select="raad:totals/@closed"/><xsl:text> closed and </xsl:text>
      <xsl:value-of select="raad:totals/@filtered"/><xsl:text> filtered ports.</xsl:text>
      <xsl:for-each select="raad:totals/raad:udp">
        <xsl:text> UDP ports: </xsl:text><xsl:call-template name="udp-counts"/><xsl:text>.</xsl:text>
      </xsl:for-each>
    </p>
    <p><span class="label">Finished </span><xsl:value-of select="finished/@timestr"/>
      <span class="label">, after </span><xsl:value-of select="finished/@elapsed"/><xsl:text> seconds.</xsl:text></p>
    <xsl:for-each select="raad:caveat">
      <p class="caveat"><xsl:value-of select="@text"/></p>
    </xsl:for-each>
  </xsl:template>

  <!-- A list of the "name" attributes of some elements, separated by commas. -->
  <xsl:template name="names">
    <xsl:param name="of"/>
    <xsl:for-each select="$of">
      <xsl:if test="position() &gt; 1"><xsl:text>, </xsl:text></xsl:if>
      <xsl:value-of select="@name"/>
    </xsl:for-each>
  </xsl:template>

</xsl:stylesheet>
