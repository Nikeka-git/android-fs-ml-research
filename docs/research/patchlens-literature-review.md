# Обзор литературы для диплома PatchLens

## Android Security Bulletin и качество исходных данных

Бюллетень Android Security Bulletin (ASB) связывает идентификаторы CVE с выпусками и уровнями исправлений [36]. Farhang и соавт. сопоставили сведения о 3 171 уязвимости в ASB и бюллетенях Samsung, LG и Huawei. Они обнаружили различия в структуре сообщений производителей [1]. Zhang и соавт. исследовали другой этап — распространение исправлений между ветками ядра Linux, Android и ядрами производителей. Их результаты показывают, что публикация исправления и его применение в конкретной ветке могут существенно расходиться по времени [2]. Для PatchLens из этих работ следует разделение трёх фактов: когда опубликована карточка, к какой подсистеме она отнесена и по каким сведениям подтверждён её статус.

NVD API 2.0 предоставляет текст описания и структурированные поля CVE [37]. При этом Anwar и соавт. обнаружили в историческом снимке NVD расхождения в датах, наименованиях продуктов, оценках тяжести и классификации слабостей [3]. Это обосновывает сверку меток с первичными документами и сохранение версии снимка. Рекомендации Gebru и соавт. по документации наборов данных дополняют эту проверку. Для корпуса PatchLens в паспорте выборки следует зафиксировать назначение корпуса, дату снимка, источники, правила включения, определения меток и причины карантина [4]. Исходное описание служит входом модели, а обоснование проверяющего хранится в отдельном поле. Так можно повторить оценку с той же версией текста и независимо проверить происхождение метки.

## Файловые системы и границы классов

Lu и соавт. рассмотрели 5 079 изменений в шести файловых системах Linux, включая ext4, за восемь лет развития ядра. Их исследование показывает разнообразие работ над файловыми системами и даёт основание опираться при разметке на затронутый компонент и контекст изменения [5]. Lee и соавт. описали F2FS как файловую систему для флеш-накопителей с организацией записи на основе журналоподобной модели [6]. Gao и соавт. представили EROFS как сжатую файловую систему только для чтения, рассчитанную на устройства с ограниченными ресурсами [7]. Эти исследования обосновывают выделение отдельных тематических классов. Они изучают устройство и свойства файловых систем, поэтому качество тематического распознавания по описаниям CVE оценивается на отдельном корпусе.

В PatchLens класс `vold` обозначает управление томами Android. В документации AOSP внешним хранилищем совместно управляют системная служба StorageManagerService и служба vold [38]. Поэтому критерий этой метки привязан к функции управления томами. Для описания, где служба упомянута лишь косвенно, основание для назначения метки проверяется по контексту записи. На этом классе особенно важны письменные правила включения и независимая разметка.

## Классификация описаний CVE и выбор базового метода

Okutan и соавт. исследовали автоматическое извлечение из текстовых CVE-описаний 28 структурированных признаков из пяти областей онтологии NIST VDO [8]. Kota, Manjunatha и Vivek сопоставляли текст описания CVE с формулировками CWE при помощи моделей семантического сходства, организованных по уровням иерархии CWE [9]. Обе работы показывают, что из текста CVE можно извлекать структурированные признаки для аналитика. Их целевые признаки описывают свойства и тип слабости. Целевая метка PatchLens отвечает на отдельный вопрос — к какой подсистеме хранения относится карточка. Прямое сравнение опубликованных метрик возможно только при общей задаче, разметке и выборке.

Wang и Manning сравнивали простые методы классификации текста и показали, что выбор признаков зависит от корпуса и характера текстов [10]. В PatchLens правила по регулярным выражениям дают проверяемый ориентир. Они отвечают при наличии одного однозначного названия подсистемы в доступных полях карточки. С обучаемым классификатором их следует сравнивать на тех же записях и при одинаковой доступности полей. Контроль с удалением явных названий проверяет, сохраняет ли модель точность за счёт других признаков. Поле с объяснением разметки остаётся доступным для аудита данных.

В задаче с передачей записи на ручную проверку важна цена отказа. Geifman и El-Yaniv исследовали компромисс между долей принятых решений и ошибками среди этих решений [11]. Для PatchLens отсюда следуют два совместно публикуемых показателя. Coverage измеряет долю карточек, на которых метод дал ответ, а Selective Accuracy измеряет долю верных ответов среди них. Метка `other` означает, что карточка относится к другой теме. `unknown` означает, что метод воздержался. Дополнительно следует показывать число профильных записей, ошибочно отнесённых в `other`, поскольку такой ответ может убрать запись из профильной очереди.

## Разметка, проверка на новых данных и интерпретация результатов

Artstein и Poesio рассматривают меры согласия между аннотаторами и объясняют, как их выбор зависит от типа меток и допущений о случайном согласии [12]. Для проверки разметки PatchLens два участника могут независимо разметить одни и те же карточки по общей инструкции. До согласования следует зафиксировать первоначальные ответы, долю совпадений, коэффициент каппа Коэна для номинальных меток и таблицу разногласий по классам. Протокол согласования особенно важен для границы между `vold` и `other`.

Kapoor и Narayanan показывают, как утечка данных между обучением и проверкой завышает оценку модели [13]. В исследовании TESSERACT Pendlebury и соавт. отдельно показали влияние неверных временных разбиений на результаты защитной классификации Android-приложений [14]. Для PatchLens это обоснование будущей проверки на более поздних CVE. До оценки необходимо закрепить границу дат, определить дату доступности каждого входного поля, сохранить версии описаний и исключить попадание связанных записей по одному исправлению в разные части выборки. Правила, модель и порог отказа фиксируются до проверки на отложенном срезе. Вместе с Accuracy, Macro-F1 и показателями отказа следует публиковать абсолютные числа и результаты по каждому классу.

В эксперименте real-ml-05 из 55 карточек 52 допущены к оценке по критерию верификации. На одном стратифицированном разбиении 38/14 классификатор дал 12 верных ответов из 14 (Macro-F1 0,83111), а Regex дал 10 верных ответов из 14 (Macro-F1 0,80000) и четыре отказа. У Regex в этой выборке Coverage составляет 10/14, а Selective Accuracy — 10/10. После удаления явных названий из тестовых входов у классификатора осталось восемь верных ответов из 14 (Macro-F1 0,51778), при удалении названий из обучения и теста — семь из 14 (Macro-F1 0,37206). Эти результаты показывают компромисс между охватом и ошибками на данной выборке и чувствительность модели к явным названиям. Проверка переноса на будущие публикации остаётся отдельным экспериментом. Протокол и результаты real-ml-05 приведены в файле модуля PatchLens docs/VKR_formulation.md.

## Фаззинг файловых систем ядра и диагностическая верификация

В Chipmunk LeBlanc и соавт. исследуют согласованность после сбоя у файловых систем для персистентной памяти [15]. Её проверка зависит от состояния метаданных и от того, какие изменения сохранились к моменту отказа. В SquirrelFS та же исследовательская группа проверяет порядок обновления метаданных во время компиляции с помощью типов состояний Rust [16]. Вместе эти работы обосновывают раздельный учёт профиля файловой системы, типа проверяемого свойства и уровня полученного свидетельства. В PatchLens v5.1 профиль выбирает учебную пробу метаданных. Проверка согласованности самой файловой системы после сбоя потребовала бы отдельного эксперимента.

Cho и соавт. описывают инструментирование ядра для регистрации ошибок памяти при выполнении [17]. В PatchLens журнал WSL фиксирует прохождение проверки синтаксиса, а свидетельство от устройства учитывается только при зарегистрированном исполнении. В исследовательском контуре v5.1 действуют `ALLOW_NDK=no` и `ALLOW_ADB=no`. У всех 55 карточек корпуса `generation_eligible=false`. Поскольку исполнений на устройстве было ноль, показатель `device.marker_confirmation_rate=null`. TRL 3–4 указан как целевой диапазон прототипа. Собранные подтверждения относятся к классификации, учебной статической проверке и имитационным наблюдениям.

Arp и соавт. показывают, как выборка, разбиение и оценка влияют на достоверность результатов ML в компьютерной безопасности [18]. Для PatchLens из этого следует сообщать абсолютные числа на тесте из 14 карточек, явно отмечать переход к стратификации и проверять перенос на будущие бюллетени на отдельно отложенном временном срезе.

Mohan и соавт. оценивали восстановление после моделируемой потери питания для классических Linux-ФС, включая ext4 и F2FS [23]. Cui и соавт. изучили журналирование и восстановление именно F2FS [24]. Pillai и соавт. показали, что корректность восстановления приложения зависит от свойств сохранения, которые различаются между файловыми системами и могут зависеть от конфигурации [25]. Для PatchLens это обосновывает отдельные профили и явное указание того, что проверяет учебная проба. Оценка в v5.1 фиксирует синтаксис C и результаты имитации. Свойства восстановления ФС требуют отдельных функциональных испытаний.

## Синтез диагностических C-проб с помощью LLM, статические барьеры и безопасность промптов

В Fuzz4All Xia и соавт. используют LLM для генерации тестовых входов к инструментам обработки языков, включая C и C++ [19]. В STRUT Liu и соавт. разделяют генерацию структурированных тестовых случаев и их преобразование в C-тесты по правилам [20]. Для ограниченного учебного контура PatchLens эти работы обосновывают разделение этапов предложения кандидата и его проверки. Авторская модель `softmax_v3` выполняет тематическую маршрутизацию с вкладом в `rule-score`, равным 0. Отдельная готовая `Qwen2.5-Coder-7B-Instruct-abliterated` используется опционально для локального инференса на `127.0.0.1:1235`.

В эксперименте Perry и соавт. участники с доступом к помощнику по программированию в среднем представили менее безопасный код [21]. Пять базовых правил `C-Guardrail` в v5.1 ограничивают сеть, команды и запуск процессов, блочную запись, действия с привилегиями и область учебного профиля. В контексте патча шестое правило `PATCH_FIXTURE_ONLY` требует соответствия разрешённому учебному шаблону. Для предусмотренных режимом случаев есть резервные встроенные шаблоны. Команда `gcc -std=c99 -Wall -Wextra -fsyntax-only` проверила 34 из 34 представленных текстов в WSL, включая повторы. Протокол фиксирует проверку синтаксиса без линковки и исполнения.

StruQ связывает устойчивость к подмене инструкций со структурным разделением данных и инструкций [22]. В v5.1 `prompt_builder` блокирует некорректный или несогласованный контекст, а в сообщение допускает только разрешённые категориальные признаки и логические флаги. Сырые диффы и журналы остаются вне промпта. Это обосновывает выбор границы доверия. Данные по проверке устойчивости StruQ характеризуют систему и модели из этой публикации.

Pearce и соавт. независимо проверяли безопасность предложений помощника по программированию и обнаружили небезопасные варианты [32]. Jia и соавт. предлагают проверять соответствие предполагаемого действия исходной задаче при защите от косвенной подмены инструкций [33]. Deng и соавт. применили LLM к генерации тестовых входов для библиотек машинного обучения [34]. В v5.1 эти исследования обосновывают независимость проверки от генерации кандидата. Локальная Qwen предлагает учебный C-текст. `patch_context` с `prompt_builder` блокирует некорректный вход и допускает только разрешённые структурированные признаки. Сырые диффы остаются вне промпта. Применимость кандидата ограничивают пять базовых правил `C-Guardrail` и дополнительное `PATCH_FIXTURE_ONLY` для контекста патча.

## Анализ патчей безопасности, лексические ярлыки и безопасность хранилища Android

Dong и соавт. эмпирически выявили несогласованности в сведениях о затронутых продуктах и версиях в публичных записях [26]. Li и Paxson сопоставляли NVD, ссылки и репозитории при ретроспективном исследовании исправлений [27]. Peng и соавт. показали, что при переносе исправлений между дистрибутивами Linux возникают различия в представлении патчей [28]. В PatchLens `patch_diff_collector.py` принимает локальный снимок изменения и проверяет структуру карточки. Описание CVE, происхождение снимка и тематическая метка образуют отдельные поля анализа. При неоднозначности связь с первичным источником проверяется вручную.

Geirhos и соавт. описывают обучение по упрощённым признакам, которые дают выигрыш на стандартной выборке, но могут терять силу при изменении входных данных [29]. McCoy и соавт. исследовали этот класс проблем в NLP с помощью контрольных примеров [30]. В исследовании маршрутизации сообщений об ошибках Li и Zhong варьировали доступность текстовых признаков и показали зависимость качества маршрута от выбранного представления текста [31]. В real-ml-05 удаление имён ФС и vold проверяет чувствительность `softmax_v3` к доступности явной подсказки при неизменных карточках и метках. Явное имя может быть корректным сигналом при обычном входе. Падение оценки в абляции показывает зависимость от этого сигнала на данной выборке. Оба результата относятся к тематическому маршруту карточки.

Smalley и Craig описывают применение мандатного контроля доступа в SE Android для ограничения взаимодействий процессов и служб [35]. В PatchLens модель Android задаёт контекст для разделения файловых систем и управления томами через vold и StorageManagerService [38]. Область учебной пробы ограничена каталогом `/data/local/tmp/audit/` в `C-Guardrail`. `device_runner.py` отдельно проверяет разрешение на обработку фиксированного шаблона и при отсутствии условий оставляет запуск пропущенным. Это границы прототипа PatchLens. Политики доступа самого Android определяются системой.

## Сопоставление исследований с решениями PatchLens

| Вопрос | Основание в литературе | Следствие для диплома |
|---|---|---|
| Можно ли брать сведения о подсистеме напрямую из карточки? | Различия между бюллетенями и расхождения в полях NVD [1]–[4] | Хранить снимок, документировать происхождение метки и причину карантина |
| Почему выделены именно эти классы? | Исследования ext4, F2FS и EROFS описывают разные файловые системы [5]–[7]. AOSP описывает роль служб управления томами [38] | Описать правила для трёх файловых систем, класса управления томами и остаточного класса |
| Какие подходы подходят для сравнения? | Разметка текста CVE по заданным атрибутам, семантическое сопоставление и простые текстовые модели [8]–[10] | Сравнить правила и модель на одинаковых записях с контролем по явным названиям |
| Как учесть ручную проверку? | Селективная классификация связывает качество ответа и полноту охвата [11] | Считать отказы и ошибки отдельно, особенно ошибочный маршрут в `other` |
| Что проверяет учебная проба файловой системы? | Работы о согласованности после сбоя и проверке порядка обновления метаданных [15], [16] | Указать профиль пробы и фиксировать тот уровень проверки, который подтверждён протоколом |
| Где наблюдают ошибки памяти ядра? | Инструментирование при выполнении [17] | Учитывать статический результат, имитацию и исполнение по разным основаниям |
| Как контролировать результат синтеза C-пробы? | LLM-генерация тестовых входов, структурированные случаи и эмпирическая оценка надёжности помощников [19]–[21] | Применять правила C-Guardrail, ограничивать контекст патча шаблоном и фиксировать проверку синтаксиса |
| Какие данные допускаются в промпт? | Структурное разделение данных и инструкций [22] | Валидировать контекст и допускать только структурированные признаки |
| Как различаются свойства ext4 и F2FS при сбое? | Функциональная проверка классических ФС, журналирование F2FS и свойства сохранения [23]–[25] | Фиксировать профиль пробы и её проверенное свойство |
| Как подтверждается происхождение патча? | Несогласованность карточек, привязка к репозиторию и перенос исправлений [26]–[28] | Проверять структуру локального снимка в `patch_diff_collector.py` и сверять привязку с первичным источником |
| Насколько маршрут зависит от названия ФС? | Упрощённые признаки, контрольные примеры NLP и абляция текстовых признаков при триаже [29]–[31] | Сравнивать результаты `softmax_v3` до и после удаления явных названий |
| Как ограничен синтез учебной пробы? | Проверка кода от LLM, соответствие действий задаче и генерация тестовых входов [32]–[34] | Блокировать некорректный `patch_context`, проверять результат по правилам и фиксировать уровень проверки |
| Где заканчивается область учебной пробы? | Мандатный контроль доступа Android и роли служб хранилища [35], [38] | Ограничить область учебным каталогом и проверять допуск в раннере отдельно |
| Насколько убедительна оценка? | Исследования согласия аннотаторов, утечек и временного смещения [12]–[14], [18] | Зафиксировать разногласия, ограничить выводы текущим разбиением и проверить новый временной срез |

В рассмотренной литературе задачи анализа патчей, извлечения атрибутов CVE и классификации с отказом решаются по отдельности. Исследовательский вопрос PatchLens объединяет их на уровне рабочего процесса: в каких случаях тематический прогноз по публичной карточке повышает долю корректных назначений по сравнению с простыми правилами и сколько записей при этом остаётся в очереди ручной проверки? Текущий эксперимент даёт исходную оценку на одном разбиении. Применимость к новым бюллетеням и влияние на работу аналитика требуют самостоятельной проверки.

## Научные публикации

[1] S. Farhang, M. B. Kirdan, A. Laszka, and J. Grossklags, “An Empirical Study of Android Security Bulletins in Different Vendors,” in *Proc. The Web Conference*, 2020, pp. 3063–3069. [DOI](https://doi.org/10.1145/3366423.3380078)

[2] Z. Zhang, H. Zhang, Z. Qian, and B. Lau, “An Investigation of the Android Kernel Patch Ecosystem,” in *Proc. 30th USENIX Security Symposium*, 2021, pp. 3649–3666. [USENIX](https://www.usenix.org/conference/usenixsecurity21/presentation/zhang-zheng)

[3] A. Anwar, A. Abusnaina, S. Chen, F. Li, and D. Mohaisen, “Cleaning the NVD: Comprehensive Quality Assessment, Improvements, and Analyses,” *IEEE Transactions on Dependable and Secure Computing*, vol. 19, no. 6, pp. 4255–4269, 2022. [DOI](https://doi.org/10.1109/TDSC.2021.3125270)

[4] T. Gebru et al., “Datasheets for Datasets,” *Communications of the ACM*, vol. 64, no. 12, pp. 86–92, 2021. [DOI](https://doi.org/10.1145/3458723)

[5] L. Lu, A. C. Arpaci-Dusseau, R. H. Arpaci-Dusseau, and S. Lu, “A Study of Linux File System Evolution,” in *Proc. 11th USENIX Conference on File and Storage Technologies*, 2013, pp. 31–44. [USENIX](https://www.usenix.org/conference/fast13/technical-sessions/presentation/lu)

[6] C. Lee, D. Sim, J.-Y. Hwang, and S. Cho, “F2FS: A New File System for Flash Storage,” in *Proc. 13th USENIX Conference on File and Storage Technologies*, 2015, pp. 273–286. [USENIX](https://www.usenix.org/conference/fast15/technical-sessions/presentation/lee)

[7] X. Gao, M. Dong, X. Miao, W. Du, C. Yu, and H. Chen, “EROFS: A Compression-friendly Readonly File System for Resource-scarce Devices,” in *Proc. USENIX Annual Technical Conference*, 2019, pp. 149–162. [USENIX](https://www.usenix.org/conference/atc19/presentation/gao)

[8] A. Okutan et al., “Empirical Validation of Automated Vulnerability Curation and Characterization,” *IEEE Transactions on Software Engineering*, vol. 49, no. 5, pp. 3241–3260, 2023. [DOI](https://doi.org/10.1109/TSE.2023.3250479)

[9] Kethan Kota, Manjunatha A, and Sree Vivek S, “CWE Prediction Using CVE Description - The Semantic Similarity Approach,” *Procedia Computer Science*, vol. 235, pp. 1167–1178, 2024. [DOI](https://doi.org/10.1016/j.procs.2024.04.111)

[10] S. Wang and C. D. Manning, “Baselines and Bigrams: Simple, Good Sentiment and Topic Classification,” in *Proc. 50th Annual Meeting of the Association for Computational Linguistics*, vol. 2, 2012, pp. 90–94. [ACL Anthology](https://aclanthology.org/P12-2018/)

[11] Y. Geifman and R. El-Yaniv, “Selective Classification for Deep Neural Networks,” in *Advances in Neural Information Processing Systems*, vol. 30, 2017. [NeurIPS](https://proceedings.neurips.cc/paper_files/paper/2017/hash/4a8423d5e91fda00bb7e46540e2b0cf1-Abstract.html)

[12] R. Artstein and M. Poesio, “Inter-Coder Agreement for Computational Linguistics,” *Computational Linguistics*, vol. 34, no. 4, pp. 555–596, 2008. [ACL Anthology](https://aclanthology.org/J08-4004/)

[13] S. Kapoor and A. Narayanan, “Leakage and the Reproducibility Crisis in Machine-Learning-Based Science,” *Patterns*, vol. 4, no. 9, Art. no. 100804, 2023. [DOI](https://doi.org/10.1016/j.patter.2023.100804)

[14] F. Pendlebury, F. Pierazzi, R. Jordaney, J. Kinder, and L. Cavallaro, “TESSERACT: Eliminating Experimental Bias in Malware Classification across Space and Time,” in *Proc. 28th USENIX Security Symposium*, 2019, pp. 729–746. [USENIX](https://www.usenix.org/conference/usenixsecurity19/presentation/pendlebury)

[15] H. LeBlanc, S. Pailoor, O. Saran, I. Dillig, J. Bornholt, and V. Chidambaram, “Chipmunk: Investigating Crash-Consistency in Persistent-Memory File Systems,” in *Proc. 18th European Conference on Computer Systems (EuroSys)*, 2023. [Публикация](https://jamesbornholt.com/papers/chipmunk-eurosys23.pdf)

[16] H. LeBlanc, N. Taylor, J. Bornholt, and V. Chidambaram, “SquirrelFS: using the Rust compiler to check file-system crash consistency,” in *Proc. 18th USENIX Symposium on Operating Systems Design and Implementation (OSDI)*, 2024, pp. 387–404. [Публикация](https://www.usenix.org/conference/osdi24/presentation/leblanc)

[17] M. Cho, D. An, H. Jin, and T. Kwon, “BoKASAN: Binary-only Kernel Address Sanitizer for Effective Kernel Fuzzing,” in *Proc. 32nd USENIX Security Symposium*, 2023, pp. 4985–5002. [Публикация](https://www.usenix.org/conference/usenixsecurity23/presentation/cho)

[18] D. Arp et al., “Dos and Don'ts of Machine Learning in Computer Security,” in *Proc. 31st USENIX Security Symposium*, 2022, pp. 3971–3988. [Публикация](https://www.usenix.org/conference/usenixsecurity22/presentation/arp)

[19] C. S. Xia, M. Paltenghi, J. L. Tian, M. Pradel, and L. Zhang, “Fuzz4All: Universal Fuzzing with Large Language Models,” in *Proc. 46th IEEE/ACM International Conference on Software Engineering (ICSE)*, 2024. [Публикация](https://conf.researchr.org/details/icse-2024/icse-2024-research-track/119/Fuzz4All-Universal-Fuzzing-with-Large-Language-Models)

[20] J. Liu, C. Li, R. Chen, S. Li, B. Gu, and M. Yang, “STRUT: Structured Seed Case Guided Unit Test Generation for C Programs using LLMs,” *Proc. ACM Softw. Eng.*, ISSTA research track, 2025, doi: 10.1145/3728970. [Публикация](https://conf.researchr.org/details/issta-2025/issta-2025-papers/92/STRUT-Structured-Seed-Case-Guided-Unit-Test-Generation-for-C-Programs-using-LLMs)

[21] N. Perry, M. Srivastava, D. Kumar, and D. Boneh, “Do Users Write More Insecure Code with AI Assistants?,” in *Proc. ACM SIGSAC Conference on Computer and Communications Security (CCS)*, 2023, doi: 10.1145/3576915.3623157. [Публикация](https://cs.pomona.edu/classes/cs190/2026fa/readings/section1/5-Perry2023-CodeAssistants.pdf)

[22] S. Chen, J. Piet, C. Sitawarin, and D. Wagner, “StruQ: Defending Against Prompt Injection with Structured Queries,” in *Proc. 34th USENIX Security Symposium*, 2025, pp. 2383–2400. [Публикация](https://www.usenix.org/conference/usenixsecurity25/presentation/chen-sizhe)

[23] J. Mohan, A. Martinez, S. Ponnapalli, P. Raju, and V. Chidambaram, “Finding Crash-Consistency Bugs with Bounded Black-Box Crash Testing,” in *Proc. 13th USENIX Symposium on Operating Systems Design and Implementation (OSDI)*, 2018, pp. 33–50. [Публикация](https://www.usenix.org/conference/osdi18/presentation/mohan)

[24] Y. Cui, Z. Wang, R. Chen, and Z. Shao, “Decentralized, Epoch-based F2FS Journaling with Fine-grained Crash Recovery,” in *Proc. 19th USENIX Symposium on Operating Systems Design and Implementation (OSDI)*, 2025, pp. 879–895. [Публикация](https://www.usenix.org/conference/osdi25/presentation/cui)

[25] T. S. Pillai, V. Chidambaram, R. Alagappan, S. Al-Kiswany, A. C. Arpaci-Dusseau, and R. H. Arpaci-Dusseau, “All File Systems Are Not Created Equal: On the Complexity of Crafting Crash-Consistent Applications,” in *Proc. 11th USENIX Symposium on Operating Systems Design and Implementation (OSDI)*, 2014, pp. 433–448. [Публикация](https://www.usenix.org/conference/osdi14/technical-sessions/presentation/pillai)

[26] Y. Dong, W. Guo, Y. Chen, X. Xing, Y. Zhang, and G. Wang, “Towards the Detection of Inconsistencies in Public Security Vulnerability Reports,” in *Proc. 28th USENIX Security Symposium*, 2019, pp. 869–885. [Публикация](https://www.usenix.org/conference/usenixsecurity19/presentation/dong)

[27] F. Li and V. Paxson, “A Large-Scale Empirical Study of Security Patches,” in *Proc. ACM SIGSAC Conference on Computer and Communications Security (CCS)*, 2017, doi: 10.1145/3133956.3134072. [Публикация](https://faculty.cc.gatech.edu/~frankli/papers/li-ccs2017.pdf)

[28] J. Peng, J. Zhu, Y. Zhang, W. Chen, G. Wu, W. Wang, and J. Wei, “Toward Efficient Package Maintenance: An Empirical Study of Patch Sharing across Four Linux Distributions,” in *Proc. 48th IEEE/ACM International Conference on Software Engineering (ICSE)*, 2026, doi: 10.1145/3744916.3787836. [Публикация](https://conf.researchr.org/details/icse-2026/icse-2026-research-track/308/Toward-Efficient-Package-Maintenance-An-Empirical-Study-of-Patch-Sharing-across-Four)

[29] R. Geirhos, J.-H. Jacobsen, C. Michaelis, R. Zemel, W. Brendel, M. Bethge, and F. A. Wichmann, “Shortcut learning in deep neural networks,” *Nature Machine Intelligence*, vol. 2, pp. 665–673, 2020, doi: 10.1038/s42256-020-00257-z. [Публикация](https://www.nature.com/articles/s42256-020-00257-z)

[30] R. T. McCoy, E. Pavlick, and T. Linzen, “Right for the Wrong Reasons: Diagnosing Syntactic Heuristics in Natural Language Inference,” in *Proc. 57th Annual Meeting of the Association for Computational Linguistics (ACL)*, 2019, pp. 3428–3448. [Публикация](https://aclanthology.org/P19-1334/)

[31] Z. Li and H. Zhong, “Revisiting Textual Feature of Bug-Triage Approach,” in *Proc. 36th IEEE/ACM International Conference on Automated Software Engineering (ASE)*, Late Breaking Results, 2021. [Публикация](https://conf.researchr.org/details/ase-2021/ase-2021-late-breaking-results/1/Revisiting-Textual-Feature-of-Bug-Triage-Approach)

[32] H. Pearce, B. Ahmad, B. Tan, B. Dolan-Gavitt, and R. Karri, “Asleep at the Keyboard? Assessing the Security of GitHub Copilot’s Code Contributions,” in *Proc. IEEE Symposium on Security and Privacy (S&P)*, 2022. [Публикация](https://cs.pomona.edu/classes/cs190/2024fa/readings/section2/6-Pearce2022-Copilot.pdf)

[33] F. Jia, T. Wu, X. Qin, and A. Squicciarini, “The Task Shield: Enforcing Task Alignment to Defend Against Indirect Prompt Injection in LLM Agents,” in *Proc. 63rd Annual Meeting of the Association for Computational Linguistics (ACL)*, vol. 1, 2025, pp. 29680–29697. [Публикация](https://aclanthology.org/2025.acl-long.1435/)

[34] Y. Deng, C. S. Xia, H. Peng, C. Yang, and L. Zhang, “Large Language Models Are Zero-Shot Fuzzers: Fuzzing Deep-Learning Libraries via Large Language Models,” in *Proc. 32nd ACM SIGSOFT International Symposium on Software Testing and Analysis (ISSTA)*, 2023, doi: 10.1145/3597926.3598067. [Публикация](https://2023.issta.org/details/issta-2023-technical-papers/27/Large-Language-Models-Are-Zero-Shot-Fuzzers-Fuzzing-Deep-Learning-Libraries-via-Larg)

[35] S. Smalley and R. Craig, “Security Enhanced (SE) Android: Bringing Flexible MAC to Android,” in *Proc. Network and Distributed System Security Symposium (NDSS)*, 2013. [Публикация](https://www.ndss-symposium.org/ndss2013/ndss-2013-programme/security-enhanced-se-android-bringing-flexible-mac-android/)

## Первичная документация

[36] Android Open Source Project, “Android Security and Update Bulletins.” [AOSP](https://source.android.com/docs/security/bulletin)

[37] National Institute of Standards and Technology, “Vulnerability APIs,” National Vulnerability Database. [NVD](https://nvd.nist.gov/developers/vulnerabilities)

[38] Android Open Source Project, “Device configuration,” Android storage documentation. [AOSP](https://source.android.com/docs/core/storage/config)
