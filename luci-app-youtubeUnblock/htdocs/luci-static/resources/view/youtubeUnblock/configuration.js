'use strict';
'require view';
'require poll';
'require fs';
'require ui';
'require uci';
'require form';
'require tools.widgets as widgets';

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('youtubeUnblock'),
		]);
	},

	renderSectionTLSConfigs: function(s) {
		let o;

		o = s.option(form.Flag, "tls_enabled", _("TLS включён"), _("Отключите, если в этой секции не нужно обрабатывать TLS-трафик. Полезно, если нужна только UDP-политика."));
		o.enabled = '1';
		o.disabled = '0';
		o.default = o.enabled;
		o.rmempty = false;


		o = s.option(form.Flag, "fake_sni", _("Подделка SNI"), _("Включает fake-SNI: вместо одного ClientHello отправляется несколько пакетов. Если появляются ошибки Operation not permitted, сначала проверьте troubleshooting."));
		o.depends('tls_enabled', '1');
		o.enabled = '1'
		o.disabled = '0'
		o.default = o.disabled;
		o.rmempty = false;

		o = s.option(form.ListValue, "faking_strategy", _("Стратегия подделки"), `
			This flag determines the strategy of fake packets invalidation. 
			<ul style="list-style: disc">
			<li><code>randseq</code> specifies that random sequence/acknowledgment random will be set. This option may be handled by provider which uses conntrack with drop on invalid conntrack state firewall rule enabled. </li>
			<li><code>ttl</code> specifies that packet will be invalidated after --faking-ttl=n hops. ttl is better but may cause issues if unconfigured. </li>
			<li><code>pastseq</code> is like randseq but sequence number is not random but references the packet sent in the past (before current). </li>
			<li><code>tcp_check</code> will invalidate faking packet with invalid checksum. May be handled and dropped by some providers/TSPUs.</li>
			<li><code>md5sum</code> will invalidate faking packet with invalid TCP md5sum. md5sum is a TCP option which is handled by the destination server but may be skipped by TSPU.</li>
			</ul>`
		);
		o.depends("fake_sni", '1');
		o.widget="radio";
		o.value("pastseq", "pastseq");
		o.value("randseq", "randseq");
		o.value("ttl", "ttl");
		o.value("tcp_check", "tcp_check");
		o.value("md5sum", "md5sum");
		o.default = "pastseq";
		o.rmempty = false;

		o = s.option(form.Value, "faking_ttl", _("TTL подделки"), _("TTL для поддельного SNI-пакета. Пакет должен пройти DPI, но не дойти до сервера."));
		o.depends("faking_strategy", "ttl");
		o.default = 8;
		o.rmempty = false;

		o = s.option(form.Value, "fake_seq_offset", _("Смещение seq"), _("Смещение от исходного sequence number для поддельных пакетов. Используется стратегией randseq. Если 0, число будет случайным."));
		o.depends("faking_strategy", "randseq");
		o.default = 10000;
		o.rmempty = false;

		o = s.option(form.Value, "fake_sni_seq_len", _("Длина fake SNI"), _("Определяет, сколько поддельных ClientHello будет отправлено."));
		o.depends("fake_sni", "1")
		o.default = 1;
		o.rmempty = false;

		o = s.option(form.ListValue, "fake_sni_type", _("Тип fake SNI"), _("Тип сообщения для поддельного пакета. Для random используется случайная длина и payload. Для default используется стандартный payload, для custom - payload из поля ниже."));
		o.depends("fake_sni", "1");
		o.widget="radio";
		o.value("default", "default");
		o.value("custom", "custom");
		o.value("random", "random");
		o.default = "default";
		o.rmempty = false;

		o = s.option(form.Value, "fake_custom_payload", _("Свои данные fake"), _("Используется с fake-sni-type=custom. Укажите payload вручную в hex-формате."));
		o.depends("fake_sni_type", "custom");

		o = s.option(form.ListValue, "frag", _("Стратегия фрагментации"), _("Определяет, как дробить пакет. По умолчанию используется TCP. IP-фрагментация может блокироваться DPI. None отключает фрагментацию."));
		o.depends('tls_enabled', '1');
		o.widget="radio";
		o.value("tcp", "tcp");
		o.value("ip", "ip");
		o.value("none", "none");
		o.default = "tcp";
		o.rmempty = false;

		o = s.option(form.Flag, "frag_sni_reverse", _("Фрагменты в обратном порядке"), _("Отправлять фрагменты ClientHello в обратном порядке."));
		o.depends("frag", "tcp");
		o.depends("frag", "ip");
		o.enabled = '1'
		o.disabled = '0'
		o.default = o.enabled;
		o.rmempty = false;

		o = s.option(form.Flag, "frag_sni_faked", _("Фальшивые фрагменты"), _("Отправлять поддельные пакеты рядом с ClientHello."));
		o.depends("frag", "tcp");
		o.depends("frag", "ip");
		o.enabled = '1'
		o.disabled = '0'
		o.default = o.disabled;
		o.rmempty = false;

		o = s.option(form.Flag, "frag_middle_sni", _("Резать посередине SNI"), _("Разделять пакет посередине SNI-данных."));
		o.depends("frag", "tcp");
		o.depends("frag", "ip");
		o.enabled = '1'
		o.disabled = '0'
		o.default = o.enabled;
		o.rmempty = false;

		o = s.option(form.Value, "frag_sni_pos", _("Позиция разреза"), _("Разделять пакет в указанной позиции."));
		o.depends("frag", "tcp");
		o.depends("frag", "ip");
		o.rmempty = false;
		o.default = 1;

		o = s.option(form.Value, "seg2delay", _("Задержка 2-го сегмента"), _("Задержка перед отправкой второй части разделённого пакета."));
		o.depends('tls_enabled', '1');
		o.default = 0;

		o = s.option(form.Value, "fk_winsize", _("Окно фрагментации"), _("Размер окна для фрагментированного TCP-пакета."));
		o.depends("frag", "tcp");
		o.depends("frag", "ip");
		o.default = 0;
		o.rmempty = false;
		
		o = s.option(form.Flag, "synfake", _("Synfake"), _("Если включено, перед каждым запросом отправляется SYN-payload."));
		o.depends('tls_enabled', '1');
		o.enabled = "1";
		o.disabled = "0";
		o.default = o.disabled;
		o.rmempty = false;

		o = s.option(form.Value, "synfake_len", _("Длина synfake"), _("Размер payload для synfake."));
		o.depends("synfake", "1");
		o.default = 0;
		o.rmempty = false;	
	},
	renderSectionUDPConfigs: function(s) {
		let o;

		o = s.option(form.Flag, "quic_drop", _("Блокировать QUIC"), _("Блокировать QUIC-пакеты, попавшие в YT-DPI. Не влияет на другие UDP-пакеты."));
		o.enabled = '1'
		o.disabled = '0'
		o.default = o.disabled;
		o.rmempty = false;

		o = s.option(form.ListValue, "udp_mode", _("Режим UDP"), _("Стратегия обработки UDP: drop - удалять, fake - подделывать."));
		o.widget = "radio"
		o.depends("quic_drop", "0");
		o.value("fake", "fake");
		o.value("drop", "drop");
		o.default = "fake";
		o.rmempty = false;

		o = s.option(form.ListValue, "udp_faking_strategy", _("Стратегия подделки UDP"), _("checksum - подменить UDP checksum, ttl - ограничить TTL, none - не подделывать."));
		o.widget = "radio"
		o.depends("quic_drop", "0");
		o.value("none", "none");
		o.value("checksum", "checksum");
		o.value("ttl", "ttl");
		o.default = "none";
		o.rmempty = false;


		o = s.option(form.Value, "udp_fake_seq_len", _("Длина серии UDP fake"), _("Сколько поддельных пакетов отправлять."));
		o.depends("udp_mode", "fake");
		o.default = 6
		o.rmempty = false;

		o = s.option(form.Value, "udp_fake_len", _("Длина UDP fake"), _("Размер поддельного UDP payload."));
		o.depends("udp_mode", "fake");
		o.default = 64
		o.rmempty = false;

		o = s.option(form.DynamicList, "udp_dport_filter", _("Фильтр UDP портов"), _("Укажите UDP-порты или диапазоны портов, которые должен обрабатывать YT-DPI."));
		o.depends("quic_drop", "0");

		o = s.option(form.Flag, "udp_stun_filter", _("Фильтр UDP STUN"), _("Полезно для голосовых чатов."));
		o.depends("quic_drop", "0");
		o.enabled = '1'
		o.disabled = '0'
		o.default = o.disabled;
		o.rmempty = false;

		o = s.option(form.ListValue, "udp_filter_quic", _("Фильтр UDP QUIC"), _("Включить фильтрацию QUIC для UDP-обработчика."));
		o.widget = "radio"
		o.depends("quic_drop", "0");
		o.value("disabled", "disabled");
		o.value("all", "all");
		o.default = "disabled";
		o.rmempty = false;

	},
	renderDomainConfigs: function(s) {
		let o;

		o = s.option(form.Flag, "all_domains", _("Все домены"), _("Обрабатывать каждый ClientHello."));
		o.enabled = "1";
		o.disabled = "0";
		o.default = o.disabled;
		o.rmempty = false;

		o = s.option(form.DynamicList, "sni_domains", _("Домены SNI"), _("Список доменов, которые нужно обрабатывать."));
		o.depends("all_domains", "0");
		o.default = ["googlevideo.com", "ggpht.com", "ytimg.com", "youtube.com", "play.google.com", "youtu.be", "googleapis.com", "googleusercontent.com", "gstatic.com", "l.google.com"];


		o = s.option(form.DynamicList, "exclude_domains", _("Исключённые домены"), _("Домены, которые нужно исключить."));


		o = s.option(form.ListValue, "sni_detection", _("Определение SNI"), _("Parse обычно ищет SNI в ClientHello. Brute проходит по всему сообщению и проверяет возможное вхождение SNI."));
		o.widget="radio";
		o.value("parse", "parse");
		o.value("brute", "brute");
		o.default = "parse";
	},
	renderGeneralConfigs: function(s) {
		let o;

		o = s.option(form.Flag, "silent", _("Тихий режим"), _("Отключить подробные сообщения"));
		o.defalt = "0"
		o.depends({"trace": "1", "!reverse": true});

		o = s.option(form.Flag, "trace", _("Трассировка"), _("Максимально подробный режим для отладки"));
		o.defalt = "0"
                o.depends({"silent": "1", "!reverse": true});

		o = s.option(form.Flag, "no_gso", _("Отключить GSO"), _("Отключить поддержку GSO-пакетов."));

		o = s.option(form.Flag, "no_ipv6", _("Отключить IPv6"), _("Отключает поддержку IPv6."));

		o = s.option(form.Value, "packet_mark", _("Метка пакета"), _("Используйте, если возникает конфликт с другими сервисами, использующими packet mark."));
		o = s.option(form.Value, "post_args", _("Доп. аргументы"), _("Всё, что указано здесь, передаётся как сырые аргументы."));
	},

	render: function(result) {
		let m, s, o;

		m = new form.Map('youtubeUnblock', _('YT-DPI - Конфигурация'), _("Подробности смотрите в README: <a href=\"https://github.com/Waujito/youtubeUnblock\">https://github.com/Waujito/youtubeUnblock</a>"));

		const general_section = m.section(form.NamedSection, "youtubeUnblock", "youtubeUnblock");
		o = general_section.option(form.ListValue, "conf_strat", _("Способ настройки"), _("Выберите: задавать параметры вручную строкой или через понятные переключатели"));
		o.widget = "radio";
		o.value("args");
		o.value("ui_flags");
		o.default = "ui_flags";
		o.rmempty = false; 

		o = general_section.option(form.TextValue, "args", "args", "Pass your list of arguments here.");
		o.depends("conf_strat", "args");

		o = general_section.option(form.SectionValue, "_flags_section", 
			form.NamedSection, "youtubeUnblock", "youtubeUnblock", _("Настройка через интерфейс"));
		o.depends("conf_strat", "ui_flags");

		const flags_section = o.subsection;
		this.renderGeneralConfigs(flags_section);

		o = flags_section.option(form.SectionValue, "_subsections_section", form.GridSection, "section", _("Секции правил"), _("Секции применяются в обратном порядке: от последней к первой. Когда секция уже обработала пакет, дальше он не идёт."));
		const subsects_section = o.subsection;
		subsects_section.addremove = true;
		subsects_section.anonymous = true;
		subsects_section.sortable  = true;
		subsects_section.cloneable = true;

		subsects_section.sectiontitle = function(section_id) {
			return uci.get('youtubeUnblock', section_id, 'name') || _('Безымянная секция');
		};

		o = subsects_section.option(form.Flag, "enabled", _("Включено"));
		o.enabled = '1';
		o.disabled = '0';
		o.default = '1';
		o.modalonly = false;
		o.editable = true;
		o.rmempty = false;

		subsects_section.tab('general', _("Общее"));

		o = subsects_section.taboption('general', form.Value, "name", _("Имя"));
		o.placeholder = _('Безымянная секция');
		o.modalonly = true;


		o = subsects_section.taboption('general', form.Value, "section_post_args", _("Параметры секции"), _("Аргументы, применяемые только к этой секции"));
		o.modalonly = true;

		
		this.renderSectionTLSConfigs({option(optionclass, ...classargs) {
			const o = subsects_section.taboption('general', optionclass, ...classargs);
			o.modalonly = true;
			return o;
		}});

		subsects_section.tab('domains', _("Домены"));
		this.renderDomainConfigs({option(optionclass, ...classargs) {
			const o = subsects_section.taboption('domains', optionclass, ...classargs);
			o.modalonly = true;
			return o;
		}});
		
		subsects_section.tab('udp', _("UDP"));
		this.renderSectionUDPConfigs({option(optionclass, ...classargs) {
			const o = subsects_section.taboption('udp', optionclass, ...classargs);
			o.modalonly = true;
			return o;
		}});

		return m.render();
	}
});
